-- SQL-Managed Users (UUIDv7 Internal Identity), Generic OIDC Identities,
-- Self-Service Invites & Admin RPCs (RFC 0003, PostgreSQL 18).
--
-- Replaces cluster-global per-user PostgreSQL roles and single-IdP `mcp.users` with:
--   - `context.users`        (immutable UUIDv7 `id` PK, renameable unique `username`,
--                             vault/admin/enabled flags, non-null `tokens_valid_after`)
--   - `context.user_directory` (fail-closed context-owned view exposing only
--                             (id, username, display_name, enabled) to active app users)
--   - `mcp.users_ro`         (context-owned SELECT-only view exposing `user_id` + auth metadata;
--                             preserves ZERO context/vault USAGE for lifecontext_mcp)
--   - `mcp.user_identities`  (multi-IdP (issuer, subject) -> user_id UUID mapping)
--   - `mcp.user_invites`     (single-use SHA-256 hashed onboarding invites keyed on user_id UUID)
--   - All internal ACL, token & ingest FKs keyed on immutable `user_id UUID`
--     (`context.circle_members`, `context.item_members`, `mcp.refresh_tokens`,
--      `ingest.sources` with `aad_owner` preserved for zero-re-encryption AES-GCM AAD,
--      `ingest.email_triage`)
--   - 4 static cluster roles (`context`, `lifecontext_mcp`, `lifecontext_user`, `lifecontext_vault`)
--     driven by transaction-local GUC `lifecontext.user_id` + belt-and-suspenders RLS
--   - 11 SECURITY DEFINER admin/invite/identity/provisioning RPCs enforcing Iron Admin Rules
--
-- Ordering inside this single migration transaction:
--   1. Create new tables (`context.users`, `mcp.user_identities`, `mcp.user_invites`),
--      `mcp.users_ro` view, and add new columns to `mcp.refresh_tokens`
--      (BEFORE user triggers attached)
--   2. Deterministic backfill from `mcp.users`, `pg_roles`, ACL/ingest/token refs,
--      migrate `mcp.refresh_tokens`, `context.circle_members`, `context.item_members`,
--      `ingest.sources` (`owner_user_id` + `aad_owner`), `ingest.email_triage` to `user_id UUID`,
--      and drop `mcp.users`
--   3. Create/update identity, directory, ACL & capability helpers + harden PUBLIC defaults
--   4. Update column defaults, reserved-name CHECKs, audit_log constraints, recent_changes view,
--      all BEFORE/AFTER write, co-own, detach, space-sync, rename-sync, vault guard & audit triggers
--   5. Replace RLS policies across `context.*` and `vault.*` (fail-closed GUC + belt-and-suspenders vault)
--   6. Create all 11 SECURITY DEFINER admin/invite/identity/provisioning RPCs
--   7. Create `context.grant_static_roles()` and invoke it if static roles already exist

-- ============================================================================
-- 1. New Tables, mcp.users_ro View & mcp.refresh_tokens Evolution
-- ============================================================================

CREATE TABLE context.users (
  id                 UUID PRIMARY KEY DEFAULT uuidv7(),
  username           TEXT NOT NULL UNIQUE CHECK (
                       username ~ '^[a-z][a-z0-9_]*$'
                       AND char_length(username) <= 63
                       AND username NOT LIKE 'space_%'
                       AND username NOT LIKE 'pg_%'
                       AND username NOT IN (
                         'postgres', 'context', 'lifecontext_app', 'lifecontext_mcp',
                         'lifecontext_user', 'lifecontext_vault', 'public'
                       )
                     ),
  display_name       TEXT NOT NULL DEFAULT '' CHECK (char_length(display_name) <= 120),
  can_access_vault   BOOLEAN NOT NULL DEFAULT FALSE,
  is_admin           BOOLEAN NOT NULL DEFAULT FALSE,
  enabled            BOOLEAN NOT NULL DEFAULT TRUE,
  tokens_valid_after TIMESTAMPTZ NOT NULL DEFAULT '-infinity',
  created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);

COMMENT ON TABLE context.users IS
  'SQL-managed user accounts with immutable UUIDv7 id, renameable unique username, vault/admin/enabled capability flags, and persistent tokens_valid_after cutoff. Runtime proxy reads solely via mcp.users_ro; runtime mutations go through SECURITY DEFINER admin RPCs.';

CREATE INDEX idx_context_users_enabled ON context.users (id) WHERE enabled;
CREATE INDEX idx_context_users_admins  ON context.users (id) WHERE is_admin AND enabled;

REVOKE ALL ON TABLE context.users FROM PUBLIC;

-- Read-only view owned by `context` (security_invoker = false) so `lifecontext_mcp`
-- can read auth/capability metadata in 1 RTT with ZERO USAGE on schema `context`.
CREATE OR REPLACE VIEW mcp.users_ro
WITH (security_invoker = false) AS
SELECT
  id AS user_id,
  username,
  display_name,
  can_access_vault,
  is_admin,
  enabled,
  tokens_valid_after
FROM context.users;

COMMENT ON VIEW mcp.users_ro IS
  'Read-only view owned by context (security_invoker = false) exposing user_id and auth/capability metadata to lifecontext_mcp with ZERO USAGE on schema context.';

REVOKE ALL ON TABLE mcp.users_ro FROM PUBLIC;

CREATE TABLE mcp.user_identities (
  issuer        TEXT NOT NULL CHECK (btrim(issuer) <> '' AND issuer = btrim(issuer)),
  subject       TEXT NOT NULL CHECK (btrim(subject) <> '' AND subject = btrim(subject)),
  user_id       UUID NOT NULL REFERENCES context.users(id) ON DELETE RESTRICT,
  email         TEXT NOT NULL DEFAULT '' CHECK (char_length(email) <= 320),
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_login_at TIMESTAMPTZ,
  PRIMARY KEY (issuer, subject)
);

COMMENT ON TABLE mcp.user_identities IS
  'External OIDC (issuer, subject) -> context.users(id) bindings. lifecontext_mcp holds SELECT ONLY; mutations pass through SECURITY DEFINER RPCs.';

CREATE INDEX idx_mcp_user_identities_user_id ON mcp.user_identities (user_id);

REVOKE ALL ON TABLE mcp.user_identities FROM PUBLIC;

CREATE TABLE mcp.user_invites (
  token_hash         BYTEA PRIMARY KEY CHECK (octet_length(token_hash) = 32),
  id                 UUID NOT NULL UNIQUE DEFAULT uuidv7(),
  user_id            UUID NOT NULL REFERENCES context.users(id) ON DELETE RESTRICT,
  created_by         TEXT NOT NULL CHECK (btrim(created_by) <> ''),
  created_by_user_id UUID REFERENCES context.users(id) ON DELETE RESTRICT,
  starter_circles    TEXT[] NOT NULL DEFAULT '{}',
  expires_at         TIMESTAMPTZ NOT NULL,
  redeemed_at        TIMESTAMPTZ,
  revoked_at         TIMESTAMPTZ,
  created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
  CHECK (redeemed_at IS NULL OR revoked_at IS NULL)
);

COMMENT ON TABLE mcp.user_invites IS
  'Single-use SHA-256 hashed onboarding invites for binding external OIDC identities to context.users(id). lifecontext_mcp holds SELECT ONLY; creation/revocation/redemption pass through SECURITY DEFINER RPCs.';

CREATE INDEX idx_mcp_user_invites_user_id
  ON mcp.user_invites (user_id)
  WHERE redeemed_at IS NULL AND revoked_at IS NULL;

CREATE INDEX idx_mcp_user_invites_expires
  ON mcp.user_invites (expires_at)
  WHERE redeemed_at IS NULL AND revoked_at IS NULL;

REVOKE ALL ON TABLE mcp.user_invites FROM PUBLIC;

-- Prepare mcp.refresh_tokens for generic OIDC (oidc_issuer, oidc_subject, user_id)
ALTER TABLE mcp.refresh_tokens RENAME COLUMN rauthy_sub TO oidc_subject;
ALTER TABLE mcp.refresh_tokens
  ADD COLUMN oidc_issuer TEXT NOT NULL DEFAULT '__legacy__'
  CHECK (btrim(oidc_issuer) <> '' AND oidc_issuer = btrim(oidc_issuer));
ALTER TABLE mcp.refresh_tokens
  ALTER COLUMN oidc_issuer DROP DEFAULT;
ALTER TABLE mcp.refresh_tokens
  ADD COLUMN user_id UUID;

-- ============================================================================
-- 2. Deterministic Backfill, UUIDv7 FK Migration & Dropping mcp.users
--    (Runs BEFORE attaching trg_audit_users so backfill does not spam audit_log)
-- ============================================================================

-- 2.1 Primary source: mcp.users (preserves enabled, timestamps, and PG vault USAGE flag; is_admin = FALSE fail-closed)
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
  AND u.db_role NOT IN (
    'postgres', 'context', 'lifecontext_app', 'lifecontext_mcp',
    'lifecontext_user', 'lifecontext_vault', 'public'
  )
  AND NOT EXISTS (SELECT 1 FROM context.circles c WHERE c.name = u.db_role)
ON CONFLICT (username) DO NOTHING;

-- 2.2 Remaining active non-superuser pg_roles with USAGE on schema context
INSERT INTO context.users (username, display_name, can_access_vault, is_admin, enabled)
SELECT
  r.rolname,
  '',
  pg_catalog.has_schema_privilege(r.oid, 'vault', 'USAGE'),
  FALSE,
  TRUE
FROM pg_catalog.pg_roles r
WHERE NOT r.rolsuper
  AND r.rolcanlogin
  AND NOT r.rolcreaterole
  AND NOT r.rolbypassrls
  AND pg_catalog.has_schema_privilege(r.oid, 'context', 'USAGE')
  AND r.rolname ~ '^[a-z][a-z0-9_]*$'
  AND char_length(r.rolname) <= 63
  AND r.rolname NOT LIKE 'space_%'
  AND r.rolname NOT LIKE 'pg_%'
  AND r.rolname NOT IN (
    'postgres', 'context', 'lifecontext_app', 'lifecontext_mcp',
    'lifecontext_user', 'lifecontext_vault', 'public'
  )
  AND NOT EXISTS (SELECT 1 FROM context.circles c WHERE c.name = r.rolname)
ON CONFLICT (username) DO NOTHING;

-- 2.3 Historical references from ACL, ingest, and refresh_tokens tables (enabled = FALSE, can_access_vault = FALSE)
INSERT INTO context.users (username, display_name, can_access_vault, is_admin, enabled)
SELECT DISTINCT candidate, '', FALSE, FALSE, FALSE
FROM (
  SELECT member     AS candidate FROM context.circle_members
  UNION
  SELECT member     AS candidate FROM context.item_members
  UNION
  SELECT owner_role AS candidate FROM ingest.sources
  UNION
  SELECT owner_role AS candidate FROM ingest.email_triage
  UNION
  SELECT db_role    AS candidate FROM mcp.refresh_tokens
) refs
WHERE candidate ~ '^[a-z][a-z0-9_]*$'
  AND char_length(candidate) <= 63
  AND candidate NOT LIKE 'space_%'
  AND candidate NOT LIKE 'pg_%'
  AND candidate NOT IN (
    'postgres', 'context', 'lifecontext_app', 'lifecontext_mcp',
    'lifecontext_user', 'lifecontext_vault', 'public'
  )
  AND NOT EXISTS (SELECT 1 FROM context.circles c WHERE c.name = candidate)
ON CONFLICT (username) DO NOTHING;

-- 2.4 Backfill mcp.refresh_tokens.user_id, prune malformed legacy rows, drop db_role, add FK & index
UPDATE mcp.refresh_tokens rt
SET user_id = cu.id
FROM context.users cu
WHERE cu.username = rt.db_role;

DELETE FROM mcp.refresh_tokens WHERE user_id IS NULL;

ALTER TABLE mcp.refresh_tokens ALTER COLUMN user_id SET NOT NULL;
ALTER TABLE mcp.refresh_tokens
  ADD CONSTRAINT refresh_tokens_user_id_fkey
  FOREIGN KEY (user_id) REFERENCES context.users(id) ON DELETE RESTRICT;

DROP INDEX IF EXISTS mcp.idx_mcp_refresh_active_role;
ALTER TABLE mcp.refresh_tokens DROP COLUMN db_role;

CREATE INDEX idx_mcp_refresh_active_user
  ON mcp.refresh_tokens (user_id)
  WHERE revoked_at IS NULL;

-- 2.5 Backfill mcp.user_identities with '__legacy__' issuer sentinel (bound on first verified serve boot)
INSERT INTO mcp.user_identities (issuer, subject, user_id, email, created_at)
SELECT '__legacy__', u.rauthy_sub, cu.id, '', u.created_at
FROM mcp.users u
JOIN context.users cu ON cu.username = u.db_role
ON CONFLICT (issuer, subject) DO NOTHING;

-- 2.6 Migrate context.circle_members and context.item_members from TEXT member -> user_id UUID
--     Drop dependent Migration 07 policies & disable user triggers during column migration
--     so backfill never invokes old member-based triggers or spams context.audit_log.
DROP POLICY IF EXISTS rls_circle_members_update ON context.circle_members;
DROP POLICY IF EXISTS rls_circle_members_delete ON context.circle_members;
DROP POLICY IF EXISTS rls_item_members_update   ON context.item_members;
DROP POLICY IF EXISTS rls_item_members_delete   ON context.item_members;

ALTER TABLE context.circle_members DISABLE TRIGGER USER;
ALTER TABLE context.item_members   DISABLE TRIGGER USER;

ALTER TABLE context.circle_members ADD COLUMN user_id UUID;
UPDATE context.circle_members cm
SET user_id = cu.id
FROM context.users cu
WHERE cu.username = cm.member;

DO $$
DECLARE
  v_unmapped BIGINT;
BEGIN
  SELECT COUNT(*) INTO v_unmapped FROM context.circle_members WHERE user_id IS NULL;
  IF v_unmapped > 0 THEN
    RAISE EXCEPTION 'Migration aborted: % context.circle_members row(s) could not be mapped to context.users', v_unmapped;
  END IF;
END $$;

ALTER TABLE context.circle_members ALTER COLUMN user_id SET NOT NULL;
ALTER TABLE context.circle_members DROP CONSTRAINT IF EXISTS circle_members_pkey;
ALTER TABLE context.circle_members DROP CONSTRAINT IF EXISTS circle_members_member_check;
DROP INDEX IF EXISTS context.idx_circle_members_member;
ALTER TABLE context.circle_members ADD PRIMARY KEY (circle, user_id);
ALTER TABLE context.circle_members
  ADD CONSTRAINT circle_members_user_id_fkey
  FOREIGN KEY (user_id) REFERENCES context.users(id) ON DELETE RESTRICT;
ALTER TABLE context.circle_members DROP COLUMN member;
CREATE INDEX idx_circle_members_user_id ON context.circle_members (user_id, circle);

ALTER TABLE context.item_members ADD COLUMN user_id UUID;
UPDATE context.item_members im
SET user_id = cu.id
FROM context.users cu
WHERE cu.username = im.member;

DO $$
DECLARE
  v_unmapped BIGINT;
BEGIN
  SELECT COUNT(*) INTO v_unmapped FROM context.item_members WHERE user_id IS NULL;
  IF v_unmapped > 0 THEN
    RAISE EXCEPTION 'Migration aborted: % context.item_members row(s) could not be mapped to context.users', v_unmapped;
  END IF;
END $$;

ALTER TABLE context.item_members ALTER COLUMN user_id SET NOT NULL;
ALTER TABLE context.item_members DROP CONSTRAINT IF EXISTS item_members_pkey;
ALTER TABLE context.item_members DROP CONSTRAINT IF EXISTS item_members_member_check;
DROP INDEX IF EXISTS context.idx_item_members_member;
ALTER TABLE context.item_members ADD PRIMARY KEY (item_id, user_id);
ALTER TABLE context.item_members
  ADD CONSTRAINT item_members_user_id_fkey
  FOREIGN KEY (user_id) REFERENCES context.users(id) ON DELETE RESTRICT;
ALTER TABLE context.item_members DROP COLUMN member;
CREATE INDEX idx_item_members_user_id ON context.item_members (user_id, item_id);

ALTER TABLE context.circle_members ENABLE TRIGGER USER;
ALTER TABLE context.item_members   ENABLE TRIGGER USER;

-- 2.7 Migrate ingest.sources (preserving owner_role -> aad_owner verbatim for AES-256-GCM AAD!)
--     and ingest.email_triage to owner_user_id UUID
ALTER TABLE ingest.sources DROP CONSTRAINT IF EXISTS sources_owner_role_fkey;
ALTER TABLE ingest.sources ADD COLUMN owner_user_id UUID;

UPDATE ingest.sources s
SET owner_user_id = cu.id
FROM context.users cu
WHERE cu.username = s.owner_role;

DO $$
DECLARE
  v_unmapped BIGINT;
BEGIN
  SELECT COUNT(*) INTO v_unmapped FROM ingest.sources WHERE owner_user_id IS NULL;
  IF v_unmapped > 0 THEN
    RAISE EXCEPTION 'Migration aborted: % ingest.sources row(s) could not be mapped to context.users', v_unmapped;
  END IF;
END $$;

ALTER TABLE ingest.sources ALTER COLUMN owner_user_id SET NOT NULL;
ALTER TABLE ingest.sources
  ADD CONSTRAINT sources_owner_user_id_fkey
  FOREIGN KEY (owner_user_id) REFERENCES context.users(id) ON DELETE RESTRICT;

-- CRITICAL AAD PRESERVATION: rename owner_role -> aad_owner with NO FK to context.users
-- so existing AES-256-GCM ciphertexts decrypt with ZERO re-encryption even across username renames.
ALTER TABLE ingest.sources RENAME COLUMN owner_role TO aad_owner;
ALTER TABLE ingest.sources
  ADD CONSTRAINT chk_ingest_sources_aad_owner_non_empty
  CHECK (btrim(aad_owner) <> '');

DROP INDEX IF EXISTS ingest.uq_ingest_sources_owner_name;
CREATE UNIQUE INDEX uq_ingest_sources_owner_name
  ON ingest.sources (owner_user_id, lower(name));

COMMENT ON TABLE ingest.sources IS
  'Per-user connected ingestion sources (IMAP, Paperless) with AES-256-GCM encrypted credentials. Keyed by owner_user_id -> context.users(id); aad_owner stores immutable AAD owner string (legacy slug or owner_user_id::text) so ciphertexts survive username renames with zero re-encryption. Accessed solely by lifecontext_mcp.';

ALTER TABLE ingest.email_triage DROP CONSTRAINT IF EXISTS email_triage_owner_role_fkey;
ALTER TABLE ingest.email_triage ADD COLUMN owner_user_id UUID;

UPDATE ingest.email_triage t
SET owner_user_id = cu.id
FROM context.users cu
WHERE cu.username = t.owner_role;

UPDATE ingest.email_triage t
SET owner_user_id = s.owner_user_id
FROM ingest.sources s
WHERE t.owner_user_id IS NULL
  AND s.id = t.source_id;

DO $$
DECLARE
  v_unmapped BIGINT;
BEGIN
  SELECT COUNT(*) INTO v_unmapped FROM ingest.email_triage WHERE owner_user_id IS NULL;
  IF v_unmapped > 0 THEN
    RAISE EXCEPTION 'Migration aborted: % ingest.email_triage row(s) could not be mapped to context.users', v_unmapped;
  END IF;
END $$;

ALTER TABLE ingest.email_triage ALTER COLUMN owner_user_id SET NOT NULL;
ALTER TABLE ingest.email_triage
  ADD CONSTRAINT email_triage_owner_user_id_fkey
  FOREIGN KEY (owner_user_id) REFERENCES context.users(id) ON DELETE RESTRICT;

DROP INDEX IF EXISTS ingest.idx_ingest_email_triage_owner_key;
DROP INDEX IF EXISTS ingest.idx_ingest_email_triage_owner_source;
ALTER TABLE ingest.email_triage DROP COLUMN owner_role;

CREATE INDEX idx_ingest_email_triage_owner_key
  ON ingest.email_triage (owner_user_id, external_key);
CREATE INDEX idx_ingest_email_triage_owner_source
  ON ingest.email_triage (owner_user_id, source_id);

-- Migrate ingest.audit_log to include immutable owner_user_id UUID (prevents cross-user
-- audit leaks on username reuse and preserves audit history across user renames).
ALTER TABLE ingest.audit_log ADD COLUMN owner_user_id UUID;

UPDATE ingest.audit_log al
SET owner_user_id = u.id
FROM context.users u
WHERE u.username = al.owner_role
  AND al.owner_user_id IS NULL;

UPDATE ingest.audit_log al
SET owner_user_id = s.owner_user_id
FROM ingest.sources s
WHERE s.id = al.source_id
  AND al.owner_user_id IS NULL;

ALTER TABLE ingest.audit_log
  ADD CONSTRAINT audit_log_owner_user_id_fkey
  FOREIGN KEY (owner_user_id) REFERENCES context.users(id) ON DELETE RESTRICT;

CREATE INDEX idx_ingest_audit_log_owner_user_id
  ON ingest.audit_log (owner_user_id, occurred_at DESC);

-- 2.8 Drop legacy mcp.users table cleanly
DROP TABLE mcp.users;

-- ============================================================================
-- 3. Identity, Directory, Capability & ACL Helpers + Default-Privilege Hardening
-- ============================================================================

-- Canonical acting user UUID from transaction-local GUC `lifecontext.user_id`.
-- Fail-closed: catches invalid UUID syntax and returns NULL (never crashes).
CREATE OR REPLACE FUNCTION context.acting_user_id()
RETURNS UUID
LANGUAGE plpgsql STABLE
SET search_path = pg_catalog AS $$
DECLARE
  v_raw TEXT;
BEGIN
  v_raw := NULLIF(btrim(COALESCE(pg_catalog.current_setting('lifecontext.user_id', true), '')), '');
  IF v_raw IS NULL THEN
    RETURN NULL;
  END IF;
  RETURN v_raw::UUID;
EXCEPTION WHEN invalid_text_representation THEN
  RETURN NULL;
END;
$$;

-- Internal helper: returns acting_user_id() ONLY if that user exists and is enabled; NULL otherwise.
CREATE OR REPLACE FUNCTION context._acting_enabled_user_id()
RETURNS UUID
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, context AS $$
  SELECT u.id
  FROM context.users u
  WHERE u.id = context.acting_user_id()
    AND u.enabled = TRUE;
$$;

-- Canonical acting human username resolved from lifecontext.user_id (fail-closed NULL if unset/invalid/disabled).
CREATE OR REPLACE FUNCTION context.acting_user()
RETURNS TEXT
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, context AS $$
  SELECT u.username
  FROM context.users u
  WHERE u.id = context.acting_user_id()
    AND u.enabled = TRUE;
$$;

-- Backwards-compatible alias for legacy helper callers.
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
    WHERE u.id = context.acting_user_id()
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
    WHERE u.id = context.acting_user_id()
      AND u.enabled = TRUE
  ), FALSE);
$$;

-- Active enabled user predicate (for RLS & write triggers without exposing context.users).
CREATE OR REPLACE FUNCTION context.my_is_enabled()
RETURNS BOOLEAN
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, context AS $$
  SELECT EXISTS (
    SELECT 1
    FROM context.users u
    WHERE u.id = context.acting_user_id()
      AND u.enabled = TRUE
  );
$$;

-- Existence check for enabled users without granting SELECT on context.users.
CREATE OR REPLACE FUNCTION context.user_exists(p_username TEXT)
RETURNS BOOLEAN
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, context AS $$
  SELECT EXISTS (
    SELECT 1
    FROM context.users u
    WHERE u.username = lower(btrim(COALESCE(p_username, '')))
      AND u.enabled = TRUE
  );
$$;

-- Resolve enabled user username -> immutable UUID without granting SELECT on context.users.
CREATE OR REPLACE FUNCTION context.resolve_user_id(p_username TEXT)
RETURNS UUID
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, context AS $$
  SELECT u.id
  FROM context.users u
  WHERE u.username = lower(btrim(COALESCE(p_username, '')))
    AND u.enabled = TRUE;
$$;

-- Fail-closed non-privileged user directory view owned by `context` (security_invoker = false).
-- Returns 0 rows when lifecontext.user_id is unset/empty/invalid/disabled; NEVER exposes
-- is_admin, can_access_vault, or tokens_valid_after.
CREATE OR REPLACE VIEW context.user_directory
WITH (security_invoker = false) AS
SELECT
  id,
  username,
  display_name,
  enabled
FROM context.users
WHERE context.acting_user_id() IS NOT NULL
  AND context.my_is_enabled();

COMMENT ON VIEW context.user_directory IS
  'Fail-closed non-privileged user directory view exposing only (id, username, display_name, enabled) to active authenticated app users. Returns 0 rows when lifecontext.user_id is unset, invalid, or disabled.';

REVOKE ALL ON TABLE context.user_directory FROM PUBLIC;

-- Internal user_id-parameterized ACL helpers: STRICTLY non-callable by app roles (zero cross-user oracle!)
CREATE OR REPLACE FUNCTION context._circle_access_for_user(p_circle TEXT, p_user_id UUID)
RETURNS SMALLINT
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, context AS $$
  SELECT COALESCE((
    SELECT context.role_rank(cm.role)
    FROM context.circle_members cm
    JOIN context.circles c ON c.name = cm.circle AND c.archived_at IS NULL
    WHERE cm.circle = p_circle AND cm.user_id = p_user_id
  ), 0::SMALLINT);
$$;

CREATE OR REPLACE FUNCTION context._circle_access_any_for_user(p_circle TEXT, p_user_id UUID)
RETURNS SMALLINT
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, context AS $$
  SELECT COALESCE((
    SELECT context.role_rank(cm.role)
    FROM context.circle_members cm
    WHERE cm.circle = p_circle AND cm.user_id = p_user_id
  ), 0::SMALLINT);
$$;

CREATE OR REPLACE FUNCTION context._item_access_for_user(p_item_id UUID, p_user_id UUID)
RETURNS SMALLINT
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, context AS $$
  SELECT GREATEST(
    COALESCE((
      SELECT context.role_rank(im.role)
      FROM context.item_members im
      WHERE im.item_id = p_item_id AND im.user_id = p_user_id
    ), 0::SMALLINT),
    COALESCE((
      SELECT MAX(LEAST(context.role_rank(cm.role), context.role_rank(ic.access)))
      FROM context.item_circles ic
      JOIN context.circles c ON c.name = ic.circle AND c.archived_at IS NULL
      JOIN context.circle_members cm ON cm.circle = ic.circle AND cm.user_id = p_user_id
      WHERE ic.item_id = p_item_id
    ), 0::SMALLINT)
  )::SMALLINT;
$$;

CREATE OR REPLACE FUNCTION context._item_from_version_for_user(p_item_id UUID, p_user_id UUID)
RETURNS INTEGER
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, context AS $$
  SELECT MIN(v) FROM (
    SELECT im.from_version AS v
    FROM context.item_members im
    WHERE im.item_id = p_item_id AND im.user_id = p_user_id
    UNION ALL
    SELECT ic.from_version AS v
    FROM context.item_circles ic
    JOIN context.circles c ON c.name = ic.circle AND c.archived_at IS NULL
    JOIN context.circle_members cm ON cm.circle = ic.circle AND cm.user_id = p_user_id
    WHERE ic.item_id = p_item_id
  ) grants;
$$;

CREATE OR REPLACE FUNCTION context._secret_from_version_for_user(p_item_id UUID, p_user_id UUID)
RETURNS INTEGER
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, context AS $$
  SELECT MIN(v) FROM (
    SELECT im.from_secret_version AS v
    FROM context.item_members im
    WHERE im.item_id = p_item_id AND im.user_id = p_user_id
    UNION ALL
    SELECT ic.from_secret_version AS v
    FROM context.item_circles ic
    JOIN context.circles c ON c.name = ic.circle AND c.archived_at IS NULL
    JOIN context.circle_members cm ON cm.circle = ic.circle AND cm.user_id = p_user_id
    WHERE ic.item_id = p_item_id
  ) grants;
$$;

CREATE OR REPLACE FUNCTION context._item_added_at_for_user(p_item_id UUID, p_user_id UUID)
RETURNS TIMESTAMPTZ
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, context AS $$
  SELECT MIN(ts) FROM (
    SELECT im.added_at AS ts
    FROM context.item_members im
    WHERE im.item_id = p_item_id AND im.user_id = p_user_id
    UNION ALL
    SELECT GREATEST(ic.added_at, cm.joined_at) AS ts
    FROM context.item_circles ic
    JOIN context.circles c ON c.name = ic.circle AND c.archived_at IS NULL
    JOIN context.circle_members cm ON cm.circle = ic.circle AND cm.user_id = p_user_id
    WHERE ic.item_id = p_item_id
  ) grants;
$$;

-- Caller-scoped helpers (always evaluate strictly for enabled acting_user_id(); zero cross-user oracle)
CREATE OR REPLACE FUNCTION context.my_circle_access(p_circle TEXT)
RETURNS SMALLINT
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, context AS $$
  SELECT context._circle_access_for_user(p_circle, context._acting_enabled_user_id());
$$;

CREATE OR REPLACE FUNCTION context.my_circle_access_any(p_circle TEXT)
RETURNS SMALLINT
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, context AS $$
  SELECT context._circle_access_any_for_user(p_circle, context._acting_enabled_user_id());
$$;

CREATE OR REPLACE FUNCTION context.my_circle_role(p_circle TEXT)
RETURNS TEXT
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, context AS $$
  SELECT cm.role
  FROM context.circle_members cm
  JOIN context.circles c ON c.name = cm.circle AND c.archived_at IS NULL
  WHERE cm.circle = p_circle
    AND cm.user_id = context._acting_enabled_user_id();
$$;

CREATE OR REPLACE FUNCTION context.my_circle_member_exists(p_circle TEXT)
RETURNS BOOLEAN
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, context AS $$
  SELECT EXISTS (
    SELECT 1
    FROM context.circle_members cm
    WHERE cm.circle = p_circle
      AND cm.user_id = context._acting_enabled_user_id()
  );
$$;

CREATE OR REPLACE FUNCTION context.my_item_access(p_item_id UUID)
RETURNS SMALLINT
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, context AS $$
  SELECT context._item_access_for_user(p_item_id, context._acting_enabled_user_id());
$$;

CREATE OR REPLACE FUNCTION context.my_item_access_name(p_item_id UUID)
RETURNS TEXT
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, context AS $$
  SELECT CASE context._item_access_for_user(p_item_id, context._acting_enabled_user_id())
    WHEN 3 THEN 'owner'
    WHEN 2 THEN 'write'
    WHEN 1 THEN 'read'
    ELSE NULL
  END;
$$;

CREATE OR REPLACE FUNCTION context.my_item_from_version(p_item_id UUID)
RETURNS INTEGER
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, context AS $$
  SELECT context._item_from_version_for_user(p_item_id, context._acting_enabled_user_id());
$$;

CREATE OR REPLACE FUNCTION context.my_secret_from_version(p_item_id UUID)
RETURNS INTEGER
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, context AS $$
  SELECT context._secret_from_version_for_user(p_item_id, context._acting_enabled_user_id());
$$;

CREATE OR REPLACE FUNCTION context.my_item_added_at(p_item_id UUID)
RETURNS TIMESTAMPTZ
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, context AS $$
  SELECT context._item_added_at_for_user(p_item_id, context._acting_enabled_user_id());
$$;

CREATE OR REPLACE FUNCTION context.item_current_space(p_item_id UUID)
RETURNS TEXT
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, context AS $$
  SELECT CASE
    WHEN context._item_access_for_user(p_item_id, context._acting_enabled_user_id()) >= 1
      THEN (SELECT i.space FROM context.items i WHERE i.id = p_item_id)
    ELSE NULL
  END;
$$;

-- Drop obsolete Migration 07 role-string internal helpers
DROP FUNCTION IF EXISTS context._circle_access_for_role(TEXT, TEXT);
DROP FUNCTION IF EXISTS context._circle_access_any_for_role(TEXT, TEXT);
DROP FUNCTION IF EXISTS context._item_access_for_role(UUID, TEXT);
DROP FUNCTION IF EXISTS context._item_from_version_for_role(UUID, TEXT);
DROP FUNCTION IF EXISTS context._secret_from_version_for_role(UUID, TEXT);
DROP FUNCTION IF EXISTS context._item_added_at_for_role(UUID, TEXT);

-- Returns (user_id, username, allowed_spaces, can_access_vault); fail-closed (NULL, NULL, '{}', FALSE)
-- when lifecontext.user_id is unset, invalid, nonexistent, or disabled.
DROP FUNCTION IF EXISTS context.whoami();
CREATE FUNCTION context.whoami()
RETURNS TABLE (
  user_id          UUID,
  username         TEXT,
  allowed_spaces   TEXT[],
  can_access_vault BOOLEAN
)
LANGUAGE sql STABLE SECURITY INVOKER
SET search_path = pg_catalog, context AS $$
  SELECT
    CASE WHEN x.u_name IS NULL THEN NULL::UUID ELSE x.u_id END,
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
          WHERE cm.user_id = x.u_id
        ) u
        ORDER BY s
      ), ARRAY[x.u_name])
    END,
    context.my_can_access_vault()
    AND pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE')
  FROM (
    SELECT
      context.acting_user_id() AS u_id,
      context.acting_user()    AS u_name
  ) x;
$$;

CREATE OR REPLACE FUNCTION context.my_circles()
RETURNS TABLE (
  circle       TEXT,
  role         TEXT,
  auto_co_own  BOOLEAN,
  description  TEXT,
  member_count BIGINT,
  item_count   BIGINT
)
LANGUAGE sql STABLE SECURITY INVOKER
SET search_path = pg_catalog, context AS $$
  SELECT
    c.name AS circle,
    cm.role,
    c.auto_co_own,
    c.description,
    (SELECT COUNT(*)::BIGINT FROM context.circle_members m WHERE m.circle = c.name) AS member_count,
    (SELECT COUNT(*)::BIGINT
     FROM context.item_circles ic
     JOIN context.items i ON i.id = ic.item_id
     WHERE ic.circle = c.name AND i.archived_at IS NULL) AS item_count
  FROM context.circles c
  JOIN context.circle_members cm
    ON cm.circle = c.name
   AND cm.user_id = context.acting_user_id()
  WHERE c.archived_at IS NULL
    AND context.my_is_enabled()
  ORDER BY c.name;
$$;

-- Explicitly harden PUBLIC execute defaults on existing and future functions
REVOKE ALL ON FUNCTION
  context.acting_user_id(),
  context._acting_enabled_user_id(),
  context.acting_role(),
  context.acting_user(),
  context.my_can_access_vault(),
  context.my_is_admin(),
  context.my_is_enabled(),
  context.user_exists(TEXT),
  context.resolve_user_id(TEXT),
  context._circle_access_for_user(TEXT, UUID),
  context._circle_access_any_for_user(TEXT, UUID),
  context._item_access_for_user(UUID, UUID),
  context._item_from_version_for_user(UUID, UUID),
  context._secret_from_version_for_user(UUID, UUID),
  context._item_added_at_for_user(UUID, UUID),
  context.my_circle_access(TEXT),
  context.my_circle_access_any(TEXT),
  context.my_circle_role(TEXT),
  context.my_circle_member_exists(TEXT),
  context.my_item_access(UUID),
  context.my_item_access_name(UUID),
  context.my_item_from_version(UUID),
  context.my_secret_from_version(UUID),
  context.my_item_added_at(UUID),
  context.item_current_space(UUID),
  context.whoami(),
  context.my_circles(),
  context.search(TEXT, TEXT, TEXT[], BOOLEAN, INTEGER)
FROM PUBLIC;

DO $$
BEGIN
  ALTER DEFAULT PRIVILEGES IN SCHEMA context REVOKE ALL ON FUNCTIONS FROM PUBLIC;
  ALTER DEFAULT PRIVILEGES IN SCHEMA vault   REVOKE ALL ON FUNCTIONS FROM PUBLIC;
  ALTER DEFAULT PRIVILEGES IN SCHEMA mcp     REVOKE ALL ON FUNCTIONS FROM PUBLIC;

  IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'context')
     AND current_user <> 'context' THEN
    ALTER DEFAULT PRIVILEGES FOR ROLE context IN SCHEMA context REVOKE ALL ON FUNCTIONS FROM PUBLIC;
    ALTER DEFAULT PRIVILEGES FOR ROLE context IN SCHEMA vault   REVOKE ALL ON FUNCTIONS FROM PUBLIC;
    ALTER DEFAULT PRIVILEGES FOR ROLE context IN SCHEMA mcp     REVOKE ALL ON FUNCTIONS FROM PUBLIC;
  END IF;
END $$;

-- ============================================================================
-- 4. Column Defaults, Reserved-Name CHECKs, Audit Constraints & Triggers
-- ============================================================================

-- 4.1 Replace all 9 DEFAULT current_user columns with DEFAULT context.acting_user()
ALTER TABLE context.items          ALTER COLUMN created_by SET DEFAULT context.acting_user();
ALTER TABLE context.items          ALTER COLUMN updated_by SET DEFAULT context.acting_user();
ALTER TABLE vault.secrets          ALTER COLUMN updated_by SET DEFAULT context.acting_user();
ALTER TABLE vault.files            ALTER COLUMN created_by SET DEFAULT context.acting_user();
ALTER TABLE context.circles        ALTER COLUMN created_by SET DEFAULT context.acting_user();
ALTER TABLE context.circle_members ALTER COLUMN invited_by SET DEFAULT context.acting_user();
ALTER TABLE context.item_members   ALTER COLUMN added_by   SET DEFAULT context.acting_user();
ALTER TABLE context.item_circles   ALTER COLUMN added_by   SET DEFAULT context.acting_user();
ALTER TABLE context.item_links     ALTER COLUMN created_by SET DEFAULT context.acting_user();

-- 4.2 Tighten reserved-name CHECK constraint on context.circles
ALTER TABLE context.circles DROP CONSTRAINT IF EXISTS circles_name_check;
ALTER TABLE context.circles ADD CONSTRAINT circles_name_check CHECK (
  name ~ '^[a-z][a-z0-9_-]*$'
  AND char_length(name) <= 63
  AND name NOT LIKE 'space_%'
  AND name NOT LIKE 'pg_%'
  AND name NOT IN (
    'postgres', 'context', 'lifecontext_app', 'lifecontext_mcp',
    'lifecontext_user', 'lifecontext_vault', 'public'
  )
);

-- 4.3 Expand context.audit_log constraints (preserving context.item_links) & update context.recent_changes
ALTER TABLE context.audit_log DROP CONSTRAINT IF EXISTS audit_log_table_name_check;
ALTER TABLE context.audit_log ADD CONSTRAINT audit_log_table_name_check
  CHECK (table_name IN (
    'context.items',
    'vault.secrets',
    'vault.files',
    'context.circles',
    'context.circle_members',
    'context.item_members',
    'context.item_circles',
    'context.item_links',
    'context.users',
    'mcp.user_invites',
    'mcp.user_identities'
  ));

ALTER TABLE context.audit_log DROP CONSTRAINT IF EXISTS audit_log_item_id_table_check;
ALTER TABLE context.audit_log ADD CONSTRAINT audit_log_item_id_table_check
  CHECK (
    (
      table_name IN (
        'context.circles',
        'context.circle_members',
        'context.users',
        'mcp.user_invites',
        'mcp.user_identities'
      )
      AND item_id IS NULL
    )
    OR (
      table_name NOT IN (
        'context.circles',
        'context.circle_members',
        'context.users',
        'mcp.user_invites',
        'mcp.user_identities'
      )
      AND item_id IS NOT NULL
    )
  );

CREATE OR REPLACE VIEW context.recent_changes
WITH (security_invoker = true) AS
SELECT
  a.id AS audit_id, a.changed_at, a.table_name, a.action, a.item_id, a.item_version,
  a.space,
  COALESCE(
    i.title,
    a.new_data->>'title',
    a.old_data->>'title',
    CASE
      WHEN a.table_name IN ('context.users', 'mcp.user_invites', 'mcp.user_identities') THEN 'user:' || a.space
      ELSE 'circle:' || a.space
    END
  ) AS item_title,
  a.changed_by, a.actor_app, a.change_reason, a.changed_fields, a.old_data, a.new_data
FROM context.audit_log a
LEFT JOIN context.items i ON i.id = a.item_id
ORDER BY a.changed_at DESC, a.id DESC;

-- 4.4 BEFORE/AFTER write triggers with Uniform Fail-Closed Actor Resolution Pattern

CREATE OR REPLACE FUNCTION context.trg_vault_secrets_before_write()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, context AS $$
DECLARE
  v_user_id UUID := context.acting_user_id();
  v_actor   TEXT := context.acting_user();
  v_pg_role TEXT := COALESCE(NULLIF(NULLIF(pg_catalog.current_setting('role', true), 'none'), ''), session_user);
BEGIN
  IF v_actor IS NULL THEN
    IF v_pg_role IN ('postgres', 'context') THEN
      v_actor := v_pg_role;
    ELSIF v_user_id IS NOT NULL THEN
      RAISE EXCEPTION 'permission denied: user account % is not active', v_user_id
        USING ERRCODE = '42501', DETAIL = 'user_disabled';
    ELSE
      RAISE EXCEPTION 'permission denied: lifecontext.user_id is not set'
        USING ERRCODE = '42501';
    END IF;
  END IF;

  IF TG_OP = 'INSERT' THEN
    NEW.version    := 1;
    NEW.updated_by := v_actor;
    NEW.updated_at := now();
  ELSE
    NEW.item_id := OLD.item_id;
    IF NEW.data IS DISTINCT FROM OLD.data THEN
      NEW.version    := OLD.version + 1;
      NEW.updated_by := v_actor;
      NEW.updated_at := now();
    ELSE
      NEW.version    := OLD.version;
      NEW.updated_by := OLD.updated_by;
      NEW.updated_at := OLD.updated_at;
    END IF;
  END IF;
  RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION context.trg_vault_files_before_write()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, context AS $$
DECLARE
  v_user_id UUID := context.acting_user_id();
  v_actor   TEXT := context.acting_user();
  v_pg_role TEXT := COALESCE(NULLIF(NULLIF(pg_catalog.current_setting('role', true), 'none'), ''), session_user);
BEGIN
  IF v_actor IS NULL THEN
    IF v_pg_role IN ('postgres', 'context') THEN
      v_actor := v_pg_role;
    ELSIF v_user_id IS NOT NULL THEN
      RAISE EXCEPTION 'permission denied: user account % is not active', v_user_id
        USING ERRCODE = '42501', DETAIL = 'user_disabled';
    ELSE
      RAISE EXCEPTION 'permission denied: lifecontext.user_id is not set'
        USING ERRCODE = '42501';
    END IF;
  END IF;

  NEW.filename     := btrim(NEW.filename);
  NEW.description  := btrim(COALESCE(NEW.description, ''));
  NEW.external_uri := NULLIF(btrim(COALESCE(NEW.external_uri, '')), '');
  NEW.mime_type    := lower(btrim(COALESCE(NEW.mime_type, '')));

  -- Auto-detect common image/PDF MIME types from magic bytes when mime_type is omitted
  IF NEW.mime_type = '' AND NEW.data IS NOT NULL THEN
    NEW.mime_type := CASE
      WHEN substring(NEW.data FROM 1 FOR 5) = '\x255044462d'::bytea THEN 'application/pdf'
      WHEN substring(NEW.data FROM 1 FOR 3) = '\xffd8ff'::bytea THEN 'image/jpeg'
      WHEN substring(NEW.data FROM 1 FOR 8) = '\x89504e470d0a1a0a'::bytea THEN 'image/png'
      WHEN substring(NEW.data FROM 1 FOR 4) = '\x47494638'::bytea THEN 'image/gif'
      WHEN substring(NEW.data FROM 1 FOR 4) = '\x52494646'::bytea
       AND substring(NEW.data FROM 9 FOR 4) = '\x57454250'::bytea THEN 'image/webp'
      WHEN substring(NEW.data FROM 5 FOR 4) = '\x66747970'::bytea
       AND substring(NEW.data FROM 9 FOR 4) IN ('\x68656963'::bytea, '\x68656978'::bytea, '\x6d696631'::bytea) THEN 'image/heic'
      ELSE ''
    END;
  END IF;

  IF TG_OP = 'INSERT' THEN
    NEW.created_by := v_actor;
    NEW.created_at := now();
    NEW.checksum   := CASE
      WHEN NEW.data IS NOT NULL THEN encode(sha256(NEW.data), 'hex')
      ELSE lower(btrim(COALESCE(NEW.checksum, '')))
    END;
  ELSE
    NEW.id         := OLD.id;
    NEW.item_id    := OLD.item_id;
    NEW.created_by := OLD.created_by;
    NEW.created_at := OLD.created_at;
    IF NEW.data IS DISTINCT FROM OLD.data THEN
      NEW.checksum := CASE
        WHEN NEW.data IS NOT NULL THEN encode(sha256(NEW.data), 'hex')
        ELSE lower(btrim(COALESCE(NEW.checksum, '')))
      END;
    ELSIF NEW.data IS NOT NULL THEN
      NEW.checksum := OLD.checksum;
    ELSE
      NEW.checksum := lower(btrim(COALESCE(NEW.checksum, '')));
    END IF;
  END IF;
  RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION context.trg_items_before_write()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, context, public AS $$
DECLARE
  v_internal CONSTANT TEXT[] := ARRAY['search_tsv', 'search_text', 'updated_at', 'updated_by', 'created_at', 'created_by', 'version', 'acl_ready'];
  v_user_id            UUID := context.acting_user_id();
  v_actor              TEXT := context.acting_user();
  v_pg_role            TEXT := COALESCE(NULLIF(NULLIF(pg_catalog.current_setting('role', true), 'none'), ''), session_user);
  v_searchable_changed BOOLEAN;
  v_meaningful_changed BOOLEAN;
BEGIN
  IF v_actor IS NULL THEN
    IF v_pg_role IN ('postgres', 'context') THEN
      v_actor := v_pg_role;
    ELSIF v_user_id IS NOT NULL THEN
      RAISE EXCEPTION 'permission denied: user account % is not active', v_user_id
        USING ERRCODE = '42501', DETAIL = 'user_disabled';
    ELSE
      RAISE EXCEPTION 'permission denied: lifecontext.user_id is not set'
        USING ERRCODE = '42501';
    END IF;
  END IF;

  NEW.space        := lower(btrim(NEW.space));
  NEW.title        := btrim(NEW.title);
  NEW.body         := COALESCE(NEW.body, '');
  NEW.external_key := NULLIF(btrim(COALESCE(NEW.external_key, '')), '');
  NEW.tags         := COALESCE(ARRAY(
    SELECT DISTINCT lower(btrim(t)) FROM unnest(COALESCE(NEW.tags, '{}'::TEXT[])) AS t
    WHERE btrim(t) <> '' ORDER BY 1
  ), '{}'::TEXT[]);

  IF TG_OP = 'INSERT' THEN
    NEW.version    := 1;
    NEW.created_by := v_actor;
    NEW.updated_by := v_actor;
    NEW.created_at := now();
    NEW.updated_at := now();
    NEW.acl_ready  := FALSE;
    v_searchable_changed := TRUE;
  ELSE
    NEW.id         := OLD.id;
    NEW.created_by := OLD.created_by;
    NEW.created_at := OLD.created_at;
    IF pg_trigger_depth() = 1 THEN
      NEW.acl_ready := OLD.acl_ready;
    END IF;

    -- Direct user updates (pg_trigger_depth() = 1) require document owner for space or archive transitions
    IF pg_trigger_depth() = 1 AND v_pg_role NOT IN ('postgres', 'context') THEN
      IF NEW.space IS DISTINCT FROM OLD.space AND context.my_item_access(OLD.id) < 3 THEN
        RAISE EXCEPTION 'Only a document owner can change item space'
          USING ERRCODE = '42501', DETAIL = 'owner_access_required';
      END IF;
      IF NEW.archived_at IS DISTINCT FROM OLD.archived_at AND context.my_item_access(OLD.id) < 3 THEN
        RAISE EXCEPTION 'Only a document owner can archive or restore an item'
          USING ERRCODE = '42501', DETAIL = 'owner_access_required';
      END IF;
    END IF;

    v_searchable_changed :=
         NEW.title IS DISTINCT FROM OLD.title
      OR NEW.body  IS DISTINCT FROM OLD.body
      OR NEW.tags  IS DISTINCT FROM OLD.tags;

    v_meaningful_changed := (to_jsonb(NEW) - v_internal) IS DISTINCT FROM (to_jsonb(OLD) - v_internal);

    IF v_meaningful_changed THEN
      NEW.version    := OLD.version + 1;
      NEW.updated_by := v_actor;
      NEW.updated_at := now();
    ELSE
      NEW.version    := OLD.version;
      NEW.updated_by := OLD.updated_by;
      NEW.updated_at := OLD.updated_at;
    END IF;
  END IF;

  IF v_searchable_changed THEN
    NEW.search_tsv :=
      setweight(to_tsvector('english', public.unaccent(NEW.title)), 'A') ||
      setweight(to_tsvector('russian', public.unaccent(NEW.title)), 'A') ||
      setweight(to_tsvector('simple',  public.unaccent(NEW.title)), 'A') ||
      setweight(to_tsvector('simple',  array_to_string(NEW.tags, ' ')), 'B') ||
      setweight(to_tsvector('english', public.unaccent(left(NEW.body, 250000))), 'C') ||
      setweight(to_tsvector('russian', public.unaccent(left(NEW.body, 250000))), 'C') ||
      setweight(to_tsvector('simple',  public.unaccent(left(NEW.body, 250000))), 'C');
    NEW.search_text := left(
      public.unaccent(concat_ws(' ', NEW.title, array_to_string(NEW.tags, ' '), NEW.body)),
      4000
    );
  END IF;

  RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION context.trg_items_after_insert_acl()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, context AS $$
DECLARE
  v_owner_id UUID;
BEGIN
  v_owner_id := context._acting_enabled_user_id();

  IF v_owner_id IS NULL THEN
    SELECT u.id INTO v_owner_id
    FROM context.users u
    WHERE u.username = NEW.created_by;
  END IF;

  IF v_owner_id IS NULL THEN
    SELECT u.id INTO v_owner_id
    FROM context.users u
    WHERE u.username = NEW.space;
  END IF;

  IF v_owner_id IS NOT NULL THEN
    INSERT INTO context.item_members (item_id, user_id, role)
    VALUES (NEW.id, v_owner_id, 'owner')
    ON CONFLICT (item_id, user_id) DO NOTHING;
  END IF;

  IF EXISTS (SELECT 1 FROM context.circles c WHERE c.name = NEW.space AND c.archived_at IS NULL) THEN
    INSERT INTO context.item_circles (item_id, circle, access)
    VALUES (NEW.id, NEW.space, 'write')
    ON CONFLICT (item_id, circle) DO NOTHING;
  END IF;

  UPDATE context.items SET acl_ready = TRUE WHERE id = NEW.id AND NOT acl_ready;
  RETURN NEW;
END;
$$;

-- SECURITY DEFINER so lifecontext_user (zero grants on context.users) can check users <-> circles collision
-- under shared per-name advisory lock 7101.
CREATE OR REPLACE FUNCTION context.trg_circles_before_write()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, context AS $$
DECLARE
  v_user_id UUID := context.acting_user_id();
  v_actor   TEXT := context.acting_user();
  v_pg_role TEXT := COALESCE(NULLIF(NULLIF(pg_catalog.current_setting('role', true), 'none'), ''), session_user);
BEGIN
  IF v_actor IS NULL THEN
    IF v_pg_role IN ('postgres', 'context') THEN
      v_actor := v_pg_role;
    ELSIF v_user_id IS NOT NULL THEN
      RAISE EXCEPTION 'permission denied: user account % is not active', v_user_id
        USING ERRCODE = '42501', DETAIL = 'user_disabled';
    ELSE
      RAISE EXCEPTION 'permission denied: lifecontext.user_id is not set'
        USING ERRCODE = '42501';
    END IF;
  END IF;

  NEW.name        := lower(btrim(NEW.name));
  NEW.description := btrim(COALESCE(NEW.description, ''));

  IF TG_OP = 'INSERT' THEN
    -- Serialize users <-> circles namespace collision check under shared per-name advisory lock
    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(NEW.name, 7101));

    IF EXISTS (SELECT 1 FROM context.users WHERE username = NEW.name) THEN
      RAISE EXCEPTION 'Circle name % conflicts with an existing user', NEW.name
        USING ERRCODE = '23514', DETAIL = 'circle_name_reserved';
    END IF;

    -- Normal runtime roles cannot spoof created_by; offline owner/superuser bootstrap may pass explicit created_by
    IF v_pg_role NOT IN ('postgres', 'context') OR NULLIF(btrim(COALESCE(NEW.created_by, '')), '') IS NULL THEN
      NEW.created_by := v_actor;
    ELSE
      NEW.created_by := lower(btrim(NEW.created_by));
    END IF;
    NEW.created_at := now();
    NEW.acl_ready  := FALSE;
  ELSE
    NEW.name       := OLD.name;
    NEW.created_by := OLD.created_by;
    NEW.created_at := OLD.created_at;
    IF pg_trigger_depth() = 1 THEN
      NEW.acl_ready := OLD.acl_ready;
    END IF;
  END IF;
  RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION context.trg_circles_after_insert_owner()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, context AS $$
DECLARE
  v_owner_id UUID;
BEGIN
  v_owner_id := context._acting_enabled_user_id();

  IF v_owner_id IS NULL THEN
    SELECT u.id INTO v_owner_id
    FROM context.users u
    WHERE u.username = NEW.created_by;
  END IF;

  IF v_owner_id IS NOT NULL THEN
    INSERT INTO context.circle_members (circle, user_id, role, invited_by, joined_at)
    VALUES (NEW.name, v_owner_id, 'owner', NEW.created_by, NEW.created_at)
    ON CONFLICT (circle, user_id) DO NOTHING;
  END IF;

  UPDATE context.circles SET acl_ready = TRUE WHERE name = NEW.name AND NOT acl_ready;
  RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION context.trg_circle_members_before_write()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, context AS $$
DECLARE
  v_caller_id    UUID := context.acting_user_id();
  v_actor        TEXT := context.acting_user();
  v_pg_role      TEXT := COALESCE(NULLIF(NULLIF(pg_catalog.current_setting('role', true), 'none'), ''), session_user);
  v_other_owners INTEGER;
  v_archived     TIMESTAMPTZ;
BEGIN
  IF v_actor IS NULL THEN
    IF v_pg_role IN ('postgres', 'context') THEN
      v_actor := v_pg_role;
    ELSIF v_pg_role = 'lifecontext_mcp' AND v_caller_id IS NULL THEN
      v_actor := COALESCE(
        NULLIF(btrim(COALESCE(pg_catalog.current_setting('lifecontext.actor', true), '')), ''),
        'system'
      );
    ELSIF v_caller_id IS NOT NULL THEN
      RAISE EXCEPTION 'permission denied: user account % is not active', v_caller_id
        USING ERRCODE = '42501', DETAIL = 'user_disabled';
    ELSE
      RAISE EXCEPTION 'permission denied: lifecontext.user_id is not set'
        USING ERRCODE = '42501';
    END IF;
  END IF;

  IF TG_OP = 'INSERT' THEN
    NEW.circle := lower(btrim(NEW.circle));

    -- Canonical lock order: lock context.circles first
    SELECT c.archived_at INTO v_archived
    FROM context.circles c
    WHERE c.name = NEW.circle
    FOR SHARE;

    IF NOT FOUND THEN
      RAISE EXCEPTION 'Circle % does not exist', NEW.circle
        USING ERRCODE = '23503';
    END IF;
    IF v_archived IS NOT NULL AND pg_trigger_depth() = 1 THEN
      RAISE EXCEPTION 'Cannot add members to archived circle %', NEW.circle
        USING ERRCODE = '23514', DETAIL = 'circle_archived';
    END IF;

    IF NEW.user_id IS NULL OR NOT EXISTS (SELECT 1 FROM context.users WHERE id = NEW.user_id) THEN
      RAISE EXCEPTION 'User % does not exist', NEW.user_id
        USING ERRCODE = '23514', DETAIL = 'member_not_found';
    END IF;

    IF v_pg_role IN ('postgres', 'context', 'lifecontext_mcp')
       AND v_caller_id IS NULL
       AND NULLIF(btrim(COALESCE(NEW.invited_by, '')), '') IS NOT NULL THEN
      NEW.invited_by := lower(btrim(NEW.invited_by));
    ELSE
      NEW.invited_by := v_actor;
    END IF;
    NEW.joined_at := now();
    RETURN NEW;
  END IF;

  IF TG_OP = 'UPDATE' THEN
    NEW.circle     := OLD.circle;
    NEW.user_id    := OLD.user_id;
    NEW.joined_at  := OLD.joined_at;
    NEW.invited_by := OLD.invited_by;

    IF OLD.role = 'owner' AND NEW.role <> 'owner' THEN
      IF OLD.user_id IS DISTINCT FROM v_caller_id AND pg_trigger_depth() = 1 THEN
        RAISE EXCEPTION 'Cannot demote another owner of circle %', OLD.circle
          USING ERRCODE = '42501', DETAIL = 'cannot_modify_co_owner';
      END IF;

      -- Canonical lock order: lock parent circle row FOR UPDATE before counting remaining owners
      PERFORM 1 FROM context.circles WHERE name = OLD.circle FOR UPDATE;

      SELECT COUNT(*)::INTEGER INTO v_other_owners
      FROM context.circle_members
      WHERE circle = OLD.circle AND role = 'owner' AND user_id <> OLD.user_id;

      IF v_other_owners = 0 THEN
        RAISE EXCEPTION 'Cannot demote the last owner of circle %', OLD.circle
          USING ERRCODE = '23514', DETAIL = 'last_owner_protected';
      END IF;
    END IF;
    RETURN NEW;
  END IF;

  -- TG_OP = 'DELETE'
  PERFORM 1 FROM context.circles WHERE name = OLD.circle FOR UPDATE;

  IF OLD.role = 'owner' THEN
    IF OLD.user_id IS DISTINCT FROM v_caller_id AND pg_trigger_depth() = 1 THEN
      RAISE EXCEPTION 'Cannot remove another owner from circle %', OLD.circle
        USING ERRCODE = '42501', DETAIL = 'cannot_modify_co_owner';
    END IF;

    SELECT COUNT(*)::INTEGER INTO v_other_owners
    FROM context.circle_members
    WHERE circle = OLD.circle AND role = 'owner' AND user_id <> OLD.user_id;

    IF v_other_owners = 0 THEN
      RAISE EXCEPTION 'Cannot remove the last owner from circle %', OLD.circle
        USING ERRCODE = '23514', DETAIL = 'last_owner_protected';
    END IF;
  END IF;

  RETURN OLD;
END;
$$;

CREATE OR REPLACE FUNCTION context.trg_circle_members_after_delete_detach()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, context AS $$
DECLARE
  v_item_ids UUID[];
BEGIN
  -- Parent circle row is already locked FOR UPDATE by trg_circle_members_before_write.
  -- Lock all candidate items in canonical ORDER BY id ASC before deleting item_circles links.
  SELECT COALESCE(ARRAY_AGG(locked.id ORDER BY locked.id), '{}'::UUID[])
  INTO v_item_ids
  FROM (
    SELECT i.id
    FROM context.items i
    JOIN context.item_circles ic ON ic.item_id = i.id AND ic.circle = OLD.circle
    WHERE NOT EXISTS (
      SELECT 1
      FROM context.item_members im
      JOIN context.circle_members cm ON cm.circle = OLD.circle AND cm.user_id = im.user_id
      WHERE im.item_id = i.id AND im.role = 'owner'
    )
    ORDER BY i.id ASC
    FOR UPDATE OF i
  ) locked;

  IF cardinality(v_item_ids) > 0 THEN
    DELETE FROM context.item_circles
    WHERE circle = OLD.circle AND item_id = ANY(v_item_ids);
  END IF;

  RETURN OLD;
END;
$$;

CREATE OR REPLACE FUNCTION context.trg_item_members_before_write()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, context, vault AS $$
DECLARE
  v_caller_id    UUID := context.acting_user_id();
  v_actor        TEXT := context.acting_user();
  v_pg_role      TEXT := COALESCE(NULLIF(NULLIF(pg_catalog.current_setting('role', true), 'none'), ''), session_user);
  v_item_ver     INTEGER;
  v_sec_ver      INTEGER;
  v_other_owners INTEGER;
BEGIN
  IF v_actor IS NULL THEN
    IF v_pg_role IN ('postgres', 'context') THEN
      v_actor := v_pg_role;
    ELSIF v_caller_id IS NOT NULL THEN
      RAISE EXCEPTION 'permission denied: user account % is not active', v_caller_id
        USING ERRCODE = '42501', DETAIL = 'user_disabled';
    ELSE
      RAISE EXCEPTION 'permission denied: lifecontext.user_id is not set'
        USING ERRCODE = '42501';
    END IF;
  END IF;

  IF TG_OP = 'INSERT' THEN
    IF NEW.user_id IS NULL OR NOT EXISTS (SELECT 1 FROM context.users WHERE id = NEW.user_id) THEN
      RAISE EXCEPTION 'User % does not exist', NEW.user_id
        USING ERRCODE = '23514', DETAIL = 'member_not_found';
    END IF;

    SELECT i.version INTO v_item_ver
    FROM context.items i
    WHERE i.id = NEW.item_id
    FOR SHARE;

    IF NOT FOUND THEN
      RAISE EXCEPTION 'Item % does not exist', NEW.item_id
        USING ERRCODE = '23503';
    END IF;

    SELECT s.version INTO v_sec_ver
    FROM vault.secrets s
    WHERE s.item_id = NEW.item_id;

    NEW.from_version        := v_item_ver;
    NEW.from_secret_version := CASE WHEN v_sec_ver IS NOT NULL THEN v_sec_ver + 1 ELSE 1 END;
    NEW.added_by            := v_actor;
    NEW.added_at            := now();
    RETURN NEW;
  END IF;

  IF TG_OP = 'UPDATE' THEN
    NEW.item_id             := OLD.item_id;
    NEW.user_id             := OLD.user_id;
    NEW.from_version        := OLD.from_version;
    NEW.from_secret_version := OLD.from_secret_version;
    NEW.added_by            := OLD.added_by;
    NEW.added_at            := OLD.added_at;

    IF OLD.role = 'owner' AND NEW.role <> 'owner' THEN
      IF OLD.user_id IS DISTINCT FROM v_caller_id AND pg_trigger_depth() = 1 THEN
        RAISE EXCEPTION 'Cannot demote another owner of item %', OLD.item_id
          USING ERRCODE = '42501', DETAIL = 'cannot_modify_co_owner';
      END IF;

      PERFORM 1 FROM context.items WHERE id = OLD.item_id FOR UPDATE;

      SELECT COUNT(*)::INTEGER INTO v_other_owners
      FROM context.item_members
      WHERE item_id = OLD.item_id AND role = 'owner' AND user_id <> OLD.user_id;

      IF v_other_owners = 0 THEN
        RAISE EXCEPTION 'Cannot demote the last owner of item %', OLD.item_id
          USING ERRCODE = '23514', DETAIL = 'last_owner_protected';
      END IF;
    END IF;
    RETURN NEW;
  END IF;

  -- TG_OP = 'DELETE'
  PERFORM 1 FROM context.items WHERE id = OLD.item_id FOR UPDATE;

  IF OLD.role = 'owner' THEN
    IF OLD.user_id IS DISTINCT FROM v_caller_id AND pg_trigger_depth() = 1 THEN
      RAISE EXCEPTION 'Cannot remove another owner from item %', OLD.item_id
        USING ERRCODE = '42501', DETAIL = 'cannot_modify_co_owner';
    END IF;

    SELECT COUNT(*)::INTEGER INTO v_other_owners
    FROM context.item_members
    WHERE item_id = OLD.item_id AND role = 'owner' AND user_id <> OLD.user_id;

    IF v_other_owners = 0 THEN
      RAISE EXCEPTION 'Cannot remove the last owner from item %', OLD.item_id
        USING ERRCODE = '23514', DETAIL = 'last_owner_protected';
    END IF;
  END IF;

  RETURN OLD;
END;
$$;

CREATE OR REPLACE FUNCTION context.trg_item_circles_before_write()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, context, vault AS $$
DECLARE
  v_user_id  UUID := context.acting_user_id();
  v_actor    TEXT := context.acting_user();
  v_pg_role  TEXT := COALESCE(NULLIF(NULLIF(pg_catalog.current_setting('role', true), 'none'), ''), session_user);
  v_archived TIMESTAMPTZ;
  v_item_ver INTEGER;
  v_sec_ver  INTEGER;
BEGIN
  IF v_actor IS NULL THEN
    IF v_pg_role IN ('postgres', 'context') THEN
      v_actor := v_pg_role;
    ELSIF v_user_id IS NOT NULL THEN
      RAISE EXCEPTION 'permission denied: user account % is not active', v_user_id
        USING ERRCODE = '42501', DETAIL = 'user_disabled';
    ELSE
      RAISE EXCEPTION 'permission denied: lifecontext.user_id is not set'
        USING ERRCODE = '42501';
    END IF;
  END IF;

  IF TG_OP = 'INSERT' THEN
    NEW.circle := lower(btrim(NEW.circle));

    -- Canonical lock order: lock context.circles BEFORE context.items
    SELECT c.archived_at INTO v_archived
    FROM context.circles c
    WHERE c.name = NEW.circle
    FOR SHARE;

    IF NOT FOUND THEN
      RAISE EXCEPTION 'Circle % does not exist', NEW.circle
        USING ERRCODE = '23503';
    END IF;
    IF v_archived IS NOT NULL THEN
      RAISE EXCEPTION 'Cannot link item to archived circle %', NEW.circle
        USING ERRCODE = '23514', DETAIL = 'circle_archived';
    END IF;

    SELECT i.version INTO v_item_ver
    FROM context.items i
    WHERE i.id = NEW.item_id
    FOR SHARE;

    IF NOT FOUND THEN
      RAISE EXCEPTION 'Item % does not exist', NEW.item_id
        USING ERRCODE = '23503';
    END IF;

    SELECT s.version INTO v_sec_ver
    FROM vault.secrets s
    WHERE s.item_id = NEW.item_id;

    NEW.from_version        := v_item_ver;
    NEW.from_secret_version := CASE WHEN v_sec_ver IS NOT NULL THEN v_sec_ver + 1 ELSE 1 END;
    NEW.added_by            := v_actor;
    NEW.added_at            := now();
    RETURN NEW;
  END IF;

  NEW.item_id             := OLD.item_id;
  NEW.circle              := OLD.circle;
  NEW.from_version        := OLD.from_version;
  NEW.from_secret_version := OLD.from_secret_version;
  NEW.added_by            := OLD.added_by;
  NEW.added_at            := OLD.added_at;
  RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION context.trg_item_circles_after_insert_co_own()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, context AS $$
DECLARE
  v_auto_co_own BOOLEAN;
BEGIN
  IF NEW.access <> 'write' THEN
    RETURN NEW;
  END IF;

  SELECT c.auto_co_own INTO v_auto_co_own
  FROM context.circles c
  WHERE c.name = NEW.circle AND c.archived_at IS NULL;

  IF COALESCE(v_auto_co_own, FALSE) THEN
    INSERT INTO context.item_members (item_id, user_id, role)
    SELECT NEW.item_id, cm.user_id, 'owner'
    FROM context.circle_members cm
    WHERE cm.circle = NEW.circle AND cm.role = 'owner'
    ON CONFLICT (item_id, user_id) DO UPDATE
      SET role = 'owner'
      WHERE context.item_members.role <> 'owner';
  END IF;

  RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION context.trg_item_circles_after_delete_space_sync()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, context AS $$
DECLARE
  v_cur_space TEXT;
  v_ext_key   TEXT;
  v_created   TEXT;
  v_archived  TIMESTAMPTZ;
  v_new_space TEXT;
  v_new_ext   TEXT;
BEGIN
  SELECT i.space, i.external_key, i.created_by, i.archived_at
  INTO v_cur_space, v_ext_key, v_created, v_archived
  FROM context.items i
  WHERE i.id = OLD.item_id
  FOR UPDATE;

  IF NOT FOUND OR v_cur_space <> OLD.circle THEN
    RETURN OLD;
  END IF;

  -- Prefer another remaining active linked circle; otherwise a remaining owner's current personal username
  SELECT ic.circle INTO v_new_space
  FROM context.item_circles ic
  JOIN context.circles c ON c.name = ic.circle AND c.archived_at IS NULL
  WHERE ic.item_id = OLD.item_id
  ORDER BY ic.circle ASC
  LIMIT 1;

  IF v_new_space IS NULL THEN
    SELECT u.username INTO v_new_space
    FROM context.item_members im
    JOIN context.users u ON u.id = im.user_id
    WHERE im.item_id = OLD.item_id AND im.role = 'owner'
    ORDER BY (u.username = v_created) DESC, u.username ASC
    LIMIT 1;
  END IF;

  IF v_new_space IS NULL OR v_new_space = v_cur_space THEN
    RETURN OLD;
  END IF;

  v_new_ext := v_ext_key;
  IF v_ext_key IS NOT NULL AND v_archived IS NULL THEN
    IF EXISTS (
      SELECT 1 FROM context.items
      WHERE space = v_new_space
        AND external_key = v_ext_key
        AND archived_at IS NULL
        AND id <> OLD.item_id
    ) THEN
      v_new_ext := left(v_ext_key, 175) || ':detached:' || left(OLD.item_id::TEXT, 8);
    END IF;
  END IF;

  UPDATE context.items
  SET space = v_new_space, external_key = v_new_ext
  WHERE id = OLD.item_id;

  RETURN OLD;
END;
$$;

CREATE OR REPLACE FUNCTION context.trg_item_links_before_write()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, context AS $$
DECLARE
  v_user_id UUID := context.acting_user_id();
  v_actor   TEXT := context.acting_user();
  v_pg_role TEXT := COALESCE(NULLIF(NULLIF(pg_catalog.current_setting('role', true), 'none'), ''), session_user);
BEGIN
  IF v_actor IS NULL THEN
    IF v_pg_role IN ('postgres', 'context') THEN
      v_actor := v_pg_role;
    ELSIF v_user_id IS NOT NULL THEN
      RAISE EXCEPTION 'permission denied: user account % is not active', v_user_id
        USING ERRCODE = '42501', DETAIL = 'user_disabled';
    ELSE
      RAISE EXCEPTION 'permission denied: lifecontext.user_id is not set'
        USING ERRCODE = '42501';
    END IF;
  END IF;

  NEW.relation := lower(btrim(NEW.relation));
  NEW.note     := btrim(COALESCE(NEW.note, ''));

  IF TG_OP = 'INSERT' THEN
    NEW.created_by := v_actor;
    NEW.created_at := now();
  ELSE
    NEW.from_id    := OLD.from_id;
    NEW.to_id      := OLD.to_id;
    NEW.relation   := OLD.relation;
    NEW.created_by := OLD.created_by;
    NEW.created_at := OLD.created_at;
  END IF;

  RETURN NEW;
END;
$$;

-- 4.5 All 4 existing audit triggers updated with Uniform Fail-Closed Actor Resolution Pattern

CREATE OR REPLACE FUNCTION context.trg_audit_items()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, context AS $$
DECLARE
  v_internal CONSTANT TEXT[] := ARRAY['id', 'search_tsv', 'search_text', 'updated_at', 'updated_by', 'created_at', 'created_by', 'version', 'acl_ready'];
  v_user_id  UUID := context.acting_user_id();
  v_actor    TEXT := context.acting_user();
  v_pg_role  TEXT := COALESCE(NULLIF(NULLIF(pg_catalog.current_setting('role', true), 'none'), ''), session_user);
  v_app      TEXT := NULLIF(COALESCE(NULLIF(btrim(COALESCE(pg_catalog.current_setting('lifecontext.actor', true), '')), ''), NULLIF(btrim(COALESCE(pg_catalog.current_setting('application_name', true), '')), '')), '');
  v_reason   TEXT := NULLIF(btrim(COALESCE(pg_catalog.current_setting('lifecontext.reason', true), '')), '');
  v_old      JSONB;
  v_new      JSONB;
  v_changed  TEXT[];
  v_old_diff JSONB;
  v_space    TEXT;
BEGIN
  IF v_actor IS NULL THEN
    IF v_pg_role IN ('postgres', 'context') THEN
      v_actor := v_pg_role;
    ELSIF v_user_id IS NOT NULL THEN
      RAISE EXCEPTION 'permission denied: user account % is not active', v_user_id
        USING ERRCODE = '42501', DETAIL = 'user_disabled';
    ELSE
      RAISE EXCEPTION 'permission denied: lifecontext.user_id is not set'
        USING ERRCODE = '42501';
    END IF;
  END IF;

  IF TG_OP = 'INSERT' THEN
    v_new := to_jsonb(NEW) - v_internal;
    INSERT INTO context.audit_log (table_name, action, item_id, item_version, space, changed_by, actor_app, change_reason, changed_fields, old_data, new_data)
    VALUES ('context.items', 'INSERT', NEW.id, NEW.version, NEW.space, v_actor, v_app, v_reason,
            ARRAY(SELECT k FROM jsonb_object_keys(v_new) AS k ORDER BY k), NULL, v_new);
    RETURN NEW;
  END IF;

  IF TG_OP = 'UPDATE' THEN
    v_old := to_jsonb(OLD) - v_internal;
    v_new := to_jsonb(NEW) - v_internal;

    SELECT
      COALESCE(array_agg(k ORDER BY k), '{}'),
      COALESCE(jsonb_object_agg(k, v_old -> k), '{}'::jsonb)
    INTO v_changed, v_old_diff
    FROM jsonb_object_keys(v_new) AS k
    WHERE (v_old -> k) IS DISTINCT FROM (v_new -> k);

    IF cardinality(v_changed) = 0 THEN
      RETURN NEW;
    END IF;

    IF OLD.space IS DISTINCT FROM NEW.space THEN
      IF EXISTS (SELECT 1 FROM context.circles c WHERE c.name = NEW.space) THEN
        v_space    := NEW.space;
        v_old_diff := jsonb_build_object('space', OLD.space, 'redacted', true);
      ELSIF EXISTS (SELECT 1 FROM context.circles c WHERE c.name = OLD.space) THEN
        v_space := OLD.space;
        v_new   := jsonb_build_object('space', NEW.space, 'redacted', true);
      ELSE
        -- Personal-to-personal rename (e.g. username rename): no circle boundary crossed
        v_space := NEW.space;
      END IF;
    ELSE
      v_space := NEW.space;
    END IF;

    INSERT INTO context.audit_log (table_name, action, item_id, item_version, space, changed_by, actor_app, change_reason, changed_fields, old_data, new_data)
    VALUES ('context.items', 'UPDATE', NEW.id, NEW.version, v_space, v_actor, v_app, v_reason, v_changed, v_old_diff, v_new);
    RETURN NEW;
  END IF;

  INSERT INTO context.audit_log (table_name, action, item_id, item_version, space, changed_by, actor_app, change_reason, changed_fields, old_data, new_data)
  VALUES ('context.items', 'DELETE', OLD.id, OLD.version, OLD.space, v_actor, v_app, v_reason, '{}', to_jsonb(OLD) - v_internal, NULL);
  RETURN OLD;
END;
$$;

CREATE OR REPLACE FUNCTION context.trg_audit_vault()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, context, vault AS $$
DECLARE
  v_table   TEXT := TG_TABLE_SCHEMA || '.' || TG_TABLE_NAME;
  v_user_id UUID := context.acting_user_id();
  v_actor   TEXT := context.acting_user();
  v_pg_role TEXT := COALESCE(NULLIF(NULLIF(pg_catalog.current_setting('role', true), 'none'), ''), session_user);
  v_app     TEXT := NULLIF(COALESCE(NULLIF(btrim(COALESCE(pg_catalog.current_setting('lifecontext.actor', true), '')), ''), NULLIF(btrim(COALESCE(pg_catalog.current_setting('application_name', true), '')), '')), '');
  v_reason  TEXT := NULLIF(btrim(COALESCE(pg_catalog.current_setting('lifecontext.reason', true), '')), '');
  v_item_id UUID := COALESCE(NEW.item_id, OLD.item_id);
  v_ver     INTEGER := NULL;
  v_space   TEXT;
  v_changed TEXT[] := '{}';
  v_old     JSONB;
  v_new     JSONB;
BEGIN
  IF v_actor IS NULL THEN
    IF v_pg_role IN ('postgres', 'context') THEN
      v_actor := v_pg_role;
    ELSIF v_user_id IS NOT NULL THEN
      RAISE EXCEPTION 'permission denied: user account % is not active', v_user_id
        USING ERRCODE = '42501', DETAIL = 'user_disabled';
    ELSE
      RAISE EXCEPTION 'permission denied: lifecontext.user_id is not set'
        USING ERRCODE = '42501';
    END IF;
  END IF;

  SELECT i.space INTO v_space FROM context.items i WHERE i.id = v_item_id;
  IF v_space IS NULL THEN RETURN COALESCE(NEW, OLD); END IF;

  IF TG_TABLE_NAME = 'secrets' THEN
    IF TG_OP IN ('UPDATE', 'DELETE') THEN
      v_old := jsonb_build_object('keys', COALESCE((SELECT jsonb_agg(k ORDER BY k) FROM jsonb_object_keys(OLD.data) AS k), '[]'::jsonb));
    END IF;
    IF TG_OP IN ('INSERT', 'UPDATE') THEN
      v_ver := NEW.version;
      v_new := jsonb_build_object('keys', COALESCE((SELECT jsonb_agg(k ORDER BY k) FROM jsonb_object_keys(NEW.data) AS k), '[]'::jsonb));
    END IF;
    IF TG_OP = 'INSERT' THEN
      v_changed := COALESCE(ARRAY(SELECT k FROM jsonb_object_keys(NEW.data) AS k ORDER BY k), '{}');
    ELSIF TG_OP = 'UPDATE' THEN
      v_changed := COALESCE(ARRAY(
        SELECT k FROM (SELECT jsonb_object_keys(OLD.data) AS k UNION SELECT jsonb_object_keys(NEW.data) AS k) u
        WHERE (OLD.data -> k) IS DISTINCT FROM (NEW.data -> k) OR (OLD.data ? k) IS DISTINCT FROM (NEW.data ? k)
        ORDER BY k
      ), '{}');
      IF cardinality(v_changed) = 0 THEN RETURN NEW; END IF;
    END IF;
  ELSE
    IF TG_OP IN ('UPDATE', 'DELETE') THEN
      v_old := (to_jsonb(OLD) - ARRAY['data', 'item_id', 'created_by', 'created_at', 'id']) || jsonb_build_object('file_id', OLD.id);
    END IF;
    IF TG_OP IN ('INSERT', 'UPDATE') THEN
      v_new := (to_jsonb(NEW) - ARRAY['data', 'item_id', 'created_by', 'created_at', 'id']) || jsonb_build_object('file_id', NEW.id);
    END IF;
    IF TG_OP = 'INSERT' THEN
      v_changed := ARRAY['filename', 'description', 'mime_type', 'external_uri', 'size_bytes', 'checksum'];
    ELSIF TG_OP = 'UPDATE' THEN
      SELECT
        COALESCE(array_agg(k ORDER BY k), '{}'),
        jsonb_build_object('file_id', OLD.id) || COALESCE(jsonb_object_agg(k, v_old -> k), '{}'::jsonb),
        jsonb_build_object('file_id', NEW.id) || COALESCE(jsonb_object_agg(k, v_new -> k), '{}'::jsonb)
      INTO v_changed, v_old, v_new
      FROM jsonb_object_keys(v_new) AS k
      WHERE k <> 'file_id' AND (v_old -> k) IS DISTINCT FROM (v_new -> k);
      IF cardinality(v_changed) = 0 THEN RETURN NEW; END IF;
    END IF;
  END IF;

  INSERT INTO context.audit_log (
    table_name, action, item_id, item_version, space, changed_by, actor_app, change_reason, changed_fields, old_data, new_data
  )
  VALUES (
    v_table, TG_OP, v_item_id, v_ver, v_space, v_actor, v_app, v_reason, v_changed, v_old, v_new
  );

  IF TG_TABLE_NAME = 'secrets' AND TG_OP IN ('INSERT', 'UPDATE') THEN
    INSERT INTO vault.secret_versions (
      item_id, version, space, data, changed_fields, changed_at, changed_by, actor_app, change_reason
    )
    VALUES (
      v_item_id, v_ver, v_space, NEW.data, v_changed, NEW.updated_at, v_actor, v_app, v_reason
    );
  END IF;

  RETURN COALESCE(NEW, OLD);
END;
$$;

CREATE OR REPLACE FUNCTION context.trg_audit_acl()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, context AS $$
DECLARE
  v_table   TEXT := TG_TABLE_SCHEMA || '.' || TG_TABLE_NAME;
  v_user_id UUID := context.acting_user_id();
  v_actor   TEXT := context.acting_user();
  v_pg_role TEXT := COALESCE(NULLIF(NULLIF(pg_catalog.current_setting('role', true), 'none'), ''), session_user);
  v_app     TEXT := NULLIF(COALESCE(NULLIF(btrim(COALESCE(pg_catalog.current_setting('lifecontext.actor', true), '')), ''), NULLIF(btrim(COALESCE(pg_catalog.current_setting('application_name', true), '')), '')), '');
  v_reason  TEXT := NULLIF(btrim(COALESCE(pg_catalog.current_setting('lifecontext.reason', true), '')), '');
  v_item_id UUID := NULL;
  v_space   TEXT;
  v_old     JSONB := NULL;
  v_new     JSONB := NULL;
  v_changed TEXT[] := '{}';
BEGIN
  IF v_actor IS NULL THEN
    IF v_pg_role IN ('postgres', 'context') THEN
      v_actor := v_pg_role;
    ELSIF v_pg_role = 'lifecontext_mcp' AND v_user_id IS NULL THEN
      v_actor := COALESCE(v_app, 'system');
    ELSIF v_user_id IS NOT NULL THEN
      RAISE EXCEPTION 'permission denied: user account % is not active', v_user_id
        USING ERRCODE = '42501', DETAIL = 'user_disabled';
    ELSE
      RAISE EXCEPTION 'permission denied: lifecontext.user_id is not set'
        USING ERRCODE = '42501';
    END IF;
  END IF;

  -- Skip redundant noise from automatic creator bootstrap inside item/circle creation
  -- (while STILL logging auto-detach DELETEs from circle_members -> item_circles!)
  IF pg_trigger_depth() > 1 AND NOT (TG_TABLE_NAME = 'item_circles' AND TG_OP = 'DELETE') THEN
    RETURN COALESCE(NEW, OLD);
  END IF;

  IF TG_OP IN ('UPDATE', 'DELETE') THEN v_old := to_jsonb(OLD) - 'acl_ready'; END IF;
  IF TG_OP IN ('INSERT', 'UPDATE') THEN v_new := to_jsonb(NEW) - 'acl_ready'; END IF;

  IF TG_TABLE_NAME = 'circles' THEN
    v_space := COALESCE(NEW.name, OLD.name);
  ELSIF TG_TABLE_NAME = 'circle_members' THEN
    v_space := COALESCE(NEW.circle, OLD.circle);
  ELSIF TG_TABLE_NAME = 'item_members' THEN
    v_item_id := COALESCE(NEW.item_id, OLD.item_id);
    SELECT i.space INTO v_space FROM context.items i WHERE i.id = v_item_id;
  ELSIF TG_TABLE_NAME = 'item_circles' THEN
    v_item_id := COALESCE(NEW.item_id, OLD.item_id);
    v_space := COALESCE(NEW.circle, OLD.circle);
    IF pg_trigger_depth() > 1 AND TG_OP = 'DELETE' AND v_reason IS NULL THEN
      v_reason := 'Auto-detached after sole owner left circle';
    END IF;
  END IF;

  IF v_space IS NULL THEN
    RETURN COALESCE(NEW, OLD);
  END IF;

  IF TG_OP = 'INSERT' THEN
    v_changed := COALESCE(ARRAY(SELECT k FROM jsonb_object_keys(v_new) AS k ORDER BY k), '{}');
  ELSIF TG_OP = 'UPDATE' THEN
    v_changed := COALESCE(ARRAY(
      SELECT k FROM jsonb_object_keys(v_new) AS k
      WHERE (v_old -> k) IS DISTINCT FROM (v_new -> k)
      ORDER BY k
    ), '{}');
    IF cardinality(v_changed) = 0 THEN
      RETURN NEW;
    END IF;
  ELSE
    v_changed := COALESCE(ARRAY(SELECT k FROM jsonb_object_keys(v_old) AS k ORDER BY k), '{}');
  END IF;

  INSERT INTO context.audit_log (
    table_name, action, item_id, item_version, space,
    changed_by, actor_app, change_reason, changed_fields, old_data, new_data
  )
  VALUES (
    v_table, TG_OP, v_item_id, NULL, v_space,
    v_actor, v_app, v_reason, v_changed, v_old, v_new
  );

  RETURN COALESCE(NEW, OLD);
END;
$$;

CREATE OR REPLACE FUNCTION context.trg_audit_item_links()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, context AS $$
DECLARE
  v_user_id UUID := context.acting_user_id();
  v_actor   TEXT := context.acting_user();
  v_pg_role TEXT := COALESCE(NULLIF(NULLIF(pg_catalog.current_setting('role', true), 'none'), ''), session_user);
  v_app     TEXT := NULLIF(COALESCE(NULLIF(btrim(COALESCE(pg_catalog.current_setting('lifecontext.actor', true), '')), ''), NULLIF(btrim(COALESCE(pg_catalog.current_setting('application_name', true), '')), '')), '');
  v_reason  TEXT := NULLIF(btrim(COALESCE(pg_catalog.current_setting('lifecontext.reason', true), '')), '');
  v_from_id UUID := COALESCE(NEW.from_id, OLD.from_id);
  v_space   TEXT;
  v_old     JSONB := NULL;
  v_new     JSONB := NULL;
  v_changed TEXT[];
BEGIN
  IF v_actor IS NULL THEN
    IF v_pg_role IN ('postgres', 'context') THEN
      v_actor := v_pg_role;
    ELSIF v_user_id IS NOT NULL THEN
      RAISE EXCEPTION 'permission denied: user account % is not active', v_user_id
        USING ERRCODE = '42501', DETAIL = 'user_disabled';
    ELSE
      RAISE EXCEPTION 'permission denied: lifecontext.user_id is not set'
        USING ERRCODE = '42501';
    END IF;
  END IF;

  IF TG_OP = 'UPDATE' AND OLD.note IS NOT DISTINCT FROM NEW.note THEN
    RETURN NEW;
  END IF;

  SELECT i.space INTO v_space
  FROM context.items i
  WHERE i.id = v_from_id;

  IF v_space IS NULL THEN
    RETURN COALESCE(NEW, OLD);
  END IF;

  IF TG_OP = 'INSERT' THEN
    v_new := jsonb_build_object(
      'to_id',    NEW.to_id,
      'relation', NEW.relation,
      'note',     NEW.note
    );
    v_changed := ARRAY['note', 'relation', 'to_id'];
  ELSIF TG_OP = 'UPDATE' THEN
    v_old := jsonb_build_object(
      'to_id',    OLD.to_id,
      'relation', OLD.relation,
      'note',     OLD.note
    );
    v_new := jsonb_build_object(
      'to_id',    NEW.to_id,
      'relation', NEW.relation,
      'note',     NEW.note
    );
    v_changed := ARRAY['note'];
  ELSE
    v_old := jsonb_build_object(
      'to_id',    OLD.to_id,
      'relation', OLD.relation,
      'note',     OLD.note
    );
    v_changed := ARRAY['note', 'relation', 'to_id'];
  END IF;

  INSERT INTO context.audit_log (
    table_name, action, item_id, item_version, space,
    changed_by, actor_app, change_reason, changed_fields, old_data, new_data
  )
  VALUES (
    'context.item_links', TG_OP, v_from_id, NULL, v_space,
    v_actor, v_app, v_reason, v_changed, v_old, v_new
  );

  RETURN COALESCE(NEW, OLD);
END;
$$;

-- 4.6 Three triggers on context.users (attached AFTER backfill):
--     - trg_users_before_write: immutable id, normalization, users <-> circles collision check
--     - trg_users_after_rename_space_sync: atomically updates context.items.space on username rename
--     - trg_audit_users: tamper-proof audit trail tagged with user_id

CREATE OR REPLACE FUNCTION context.trg_users_before_write()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, context AS $$
BEGIN
  NEW.username     := lower(btrim(COALESCE(NEW.username, '')));
  NEW.display_name := btrim(COALESCE(NEW.display_name, ''));

  IF TG_OP = 'INSERT' THEN
    -- Serialize users <-> circles namespace collision check under shared per-name advisory lock
    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(NEW.username, 7101));

    IF EXISTS (SELECT 1 FROM context.circles WHERE name = NEW.username) THEN
      RAISE EXCEPTION 'Username % conflicts with an existing circle', NEW.username
        USING ERRCODE = '23514', DETAIL = 'username_conflicts_with_circle';
    END IF;

    NEW.created_at := now();
    NEW.updated_at := now();
  ELSE
    IF NEW.id IS DISTINCT FROM OLD.id THEN
      RAISE EXCEPTION 'User id % is immutable and cannot be changed', OLD.id
        USING ERRCODE = '23514', DETAIL = 'user_id_immutable';
    END IF;

    IF NEW.username IS DISTINCT FROM OLD.username THEN
      -- Lock both names in deterministic order under shared 7101 namespace lock
      PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(LEAST(OLD.username, NEW.username), 7101)
      );
      PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(GREATEST(OLD.username, NEW.username), 7101)
      );

      IF EXISTS (SELECT 1 FROM context.circles WHERE name = NEW.username) THEN
        RAISE EXCEPTION 'Username % conflicts with an existing circle', NEW.username
          USING ERRCODE = '23514', DETAIL = 'username_conflicts_with_circle';
      END IF;
    END IF;

    NEW.created_at := OLD.created_at;
    IF NEW.username IS DISTINCT FROM OLD.username
       OR NEW.display_name IS DISTINCT FROM OLD.display_name
       OR NEW.can_access_vault IS DISTINCT FROM OLD.can_access_vault
       OR NEW.is_admin IS DISTINCT FROM OLD.is_admin
       OR NEW.enabled IS DISTINCT FROM OLD.enabled
       OR NEW.tokens_valid_after IS DISTINCT FROM OLD.tokens_valid_after THEN
      NEW.updated_at := now();
    ELSE
      NEW.updated_at := OLD.updated_at;
    END IF;
  END IF;

  RETURN NEW;
END;
$$;

CREATE TRIGGER trg_users_before_write
  BEFORE INSERT OR UPDATE ON context.users
  FOR EACH ROW EXECUTE FUNCTION context.trg_users_before_write();

CREATE OR REPLACE FUNCTION context.trg_users_after_rename_space_sync()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, context AS $$
BEGIN
  IF NEW.username IS NOT DISTINCT FROM OLD.username THEN
    RETURN NEW;
  END IF;

  -- Lock affected personal items in canonical ORDER BY id ASC before renaming space.
  -- Runs at pg_trigger_depth() = 2 inside context.items triggers, so trg_guard_vault_space_move
  -- and trg_items_before_write owner checks are cleanly bypassed for legitimate username renames.
  PERFORM 1
  FROM context.items i
  WHERE i.space = OLD.username
  ORDER BY i.id ASC
  FOR UPDATE;

  UPDATE context.items
  SET space = NEW.username
  WHERE space = OLD.username;

  RETURN NEW;
END;
$$;

CREATE TRIGGER trg_users_after_rename_space_sync
  AFTER UPDATE OF username ON context.users
  FOR EACH ROW EXECUTE FUNCTION context.trg_users_after_rename_space_sync();

CREATE OR REPLACE FUNCTION context.trg_audit_users()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, context AS $$
DECLARE
  v_user_id UUID := context.acting_user_id();
  v_actor   TEXT := context.acting_user();
  v_pg_role TEXT := COALESCE(NULLIF(NULLIF(pg_catalog.current_setting('role', true), 'none'), ''), session_user);
  v_app     TEXT := NULLIF(COALESCE(NULLIF(btrim(COALESCE(pg_catalog.current_setting('lifecontext.actor', true), '')), ''), NULLIF(btrim(COALESCE(pg_catalog.current_setting('application_name', true), '')), '')), '');
  v_reason  TEXT := NULLIF(btrim(COALESCE(pg_catalog.current_setting('lifecontext.reason', true), '')), '');
  v_old_raw JSONB;
  v_old     JSONB := NULL;
  v_new     JSONB;
  v_changed TEXT[] := '{}';
BEGIN
  IF v_actor IS NULL THEN
    IF TG_OP = 'UPDATE'
       AND OLD.enabled = TRUE
       AND NEW.enabled = FALSE
       AND OLD.id = v_user_id THEN
      -- Valid admin self-disable: NEW.enabled is already FALSE inside AFTER UPDATE
      v_actor := NEW.username;
    ELSIF v_pg_role IN ('postgres', 'context') THEN
      v_actor := v_pg_role;
    ELSIF v_pg_role = 'lifecontext_mcp' AND v_user_id IS NULL THEN
      v_actor := COALESCE(v_app, 'system');
    ELSIF v_user_id IS NOT NULL THEN
      RAISE EXCEPTION 'permission denied: user account % is not active', v_user_id
        USING ERRCODE = '42501', DETAIL = 'user_disabled';
    ELSE
      RAISE EXCEPTION 'permission denied: lifecontext.user_id is not set'
        USING ERRCODE = '42501';
    END IF;
  END IF;

  v_new := jsonb_build_object(
    'user_id',            NEW.id,
    'username',           NEW.username,
    'display_name',       NEW.display_name,
    'can_access_vault',   NEW.can_access_vault,
    'is_admin',           NEW.is_admin,
    'enabled',            NEW.enabled,
    'tokens_valid_after', NEW.tokens_valid_after
  );

  IF TG_OP = 'INSERT' THEN
    v_changed := ARRAY(SELECT k FROM jsonb_object_keys(v_new) AS k ORDER BY k);
  ELSE
    v_old_raw := jsonb_build_object(
      'user_id',            OLD.id,
      'username',           OLD.username,
      'display_name',       OLD.display_name,
      'can_access_vault',   OLD.can_access_vault,
      'is_admin',           OLD.is_admin,
      'enabled',            OLD.enabled,
      'tokens_valid_after', OLD.tokens_valid_after
    );

    SELECT
      COALESCE(array_agg(k ORDER BY k), '{}'),
      COALESCE(jsonb_object_agg(k, v_old_raw -> k), '{}'::jsonb)
    INTO v_changed, v_old
    FROM jsonb_object_keys(v_new) AS k
    WHERE (v_old_raw -> k) IS DISTINCT FROM (v_new -> k);

    IF cardinality(v_changed) = 0 THEN
      RETURN NEW;
    END IF;
  END IF;

  INSERT INTO context.audit_log (
    table_name, action, item_id, item_version, space,
    changed_by, actor_app, change_reason, changed_fields, old_data, new_data
  )
  VALUES (
    'context.users', TG_OP, NULL, NULL, NEW.username,
    v_actor, v_app, v_reason, v_changed, v_old, v_new
  );

  RETURN NEW;
END;
$$;

CREATE TRIGGER trg_audit_users
  AFTER INSERT OR UPDATE ON context.users
  FOR EACH ROW EXECUTE FUNCTION context.trg_audit_users();

-- 4.7 Two SECURITY DEFINER vault guards from migration 08 updated for capability roles + user_id GUC

CREATE OR REPLACE FUNCTION context.trg_guard_vault_space_move()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, context, vault AS $$
DECLARE
  v_pg_role TEXT := COALESCE(NULLIF(NULLIF(pg_catalog.current_setting('role', true), 'none'), ''), session_user);
BEGIN
  IF NEW.space IS DISTINCT FROM OLD.space
     AND pg_trigger_depth() = 1
     AND v_pg_role NOT IN ('postgres', 'context')
     AND (
       NOT pg_catalog.has_schema_privilege(v_pg_role, 'vault', 'USAGE')
       OR NOT context.my_can_access_vault()
     ) THEN
    IF EXISTS (SELECT 1 FROM vault.secrets WHERE item_id = OLD.id)
       OR EXISTS (SELECT 1 FROM vault.files WHERE item_id = OLD.id) THEN
      RAISE EXCEPTION 'permission denied: cannot move item with vault attachments without vault access'
        USING ERRCODE = '42501', DETAIL = 'vault_access_denied';
    END IF;
  END IF;
  RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION vault.log_secret_read(
  p_item_id UUID,
  p_version INTEGER,
  p_space   TEXT,
  p_keys    TEXT[]
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, context, vault AS $$
DECLARE
  v_pg_role   TEXT := COALESCE(NULLIF(NULLIF(pg_catalog.current_setting('role', true), 'none'), ''), session_user);
  v_caller_id UUID := context._acting_enabled_user_id();
  v_caller    TEXT := context.acting_user();
  v_app       TEXT := NULLIF(COALESCE(NULLIF(btrim(COALESCE(pg_catalog.current_setting('lifecontext.actor', true), '')), ''), NULLIF(btrim(COALESCE(pg_catalog.current_setting('application_name', true), '')), '')), '');
  v_reason    TEXT := NULLIF(btrim(COALESCE(pg_catalog.current_setting('lifecontext.reason', true), '')), '');
  v_keys      TEXT[];
  v_valid     BOOLEAN;
BEGIN
  IF p_item_id IS NULL
     OR p_space IS NULL
     OR p_version IS NULL
     OR v_caller_id IS NULL
     OR v_caller IS NULL
     OR NOT pg_catalog.has_schema_privilege(v_pg_role, 'vault', 'USAGE')
     OR NOT context.my_can_access_vault()
     OR context._item_access_for_user(p_item_id, v_caller_id) < 1 THEN
    RAISE EXCEPTION 'permission denied for vault secret read audit'
      USING ERRCODE = '42501';
  END IF;

  -- Verify exact (version, space) matches either current vault.secrets or a visible post-share secret_versions row
  SELECT (
    EXISTS (
      SELECT 1
      FROM context.items i
      JOIN vault.secrets s ON s.item_id = i.id
      WHERE i.id = p_item_id AND s.version = p_version AND i.space = p_space
    )
    OR EXISTS (
      SELECT 1
      FROM vault.secret_versions sv
      WHERE sv.item_id = p_item_id
        AND sv.version = p_version
        AND sv.space = p_space
        AND sv.version >= context._secret_from_version_for_user(p_item_id, v_caller_id)
    )
  ) INTO v_valid;

  IF NOT COALESCE(v_valid, FALSE) THEN
    RAISE EXCEPTION 'permission denied for vault secret read audit'
      USING ERRCODE = '42501';
  END IF;

  v_keys := COALESCE(
    ARRAY(
      SELECT DISTINCT left(k, 128)
      FROM unnest(COALESCE(p_keys, '{}'::TEXT[])) AS k
      WHERE k IS NOT NULL
      ORDER BY left(k, 128)
      LIMIT 64
    ),
    '{}'::TEXT[]
  );

  INSERT INTO context.audit_log (
    table_name, action, item_id, item_version, space,
    changed_by, actor_app, change_reason, changed_fields, old_data, new_data
  )
  VALUES (
    'vault.secrets',
    'READ',
    p_item_id,
    p_version,
    p_space,
    v_caller,
    v_app,
    v_reason,
    v_keys,
    NULL,
    jsonb_build_object('keys', COALESCE(to_jsonb(v_keys), '[]'::jsonb))
  );
END;
$$;

REVOKE ALL ON FUNCTION
  context.trg_vault_secrets_before_write(),
  context.trg_vault_files_before_write(),
  context.trg_items_before_write(),
  context.trg_items_after_insert_acl(),
  context.trg_circles_before_write(),
  context.trg_circles_after_insert_owner(),
  context.trg_circle_members_before_write(),
  context.trg_circle_members_after_delete_detach(),
  context.trg_item_members_before_write(),
  context.trg_item_circles_before_write(),
  context.trg_item_circles_after_insert_co_own(),
  context.trg_item_circles_after_delete_space_sync(),
  context.trg_item_links_before_write(),
  context.trg_audit_items(),
  context.trg_audit_vault(),
  context.trg_audit_acl(),
  context.trg_audit_item_links(),
  context.trg_users_before_write(),
  context.trg_users_after_rename_space_sync(),
  context.trg_audit_users(),
  context.trg_guard_vault_space_move(),
  vault.log_secret_read(UUID, INTEGER, TEXT, TEXT[])
FROM PUBLIC;

-- ============================================================================
-- 5. Replace RLS Policies Across context.* and vault.*
-- ============================================================================

-- 5.1 context.items
DROP POLICY IF EXISTS rls_items_select ON context.items;
CREATE POLICY rls_items_select ON context.items
  FOR SELECT
  USING (
    context.my_item_access(id) >= 1
    OR (NOT acl_ready AND created_by = context.acting_user())
  );

DROP POLICY IF EXISTS rls_items_insert ON context.items;
CREATE POLICY rls_items_insert ON context.items
  FOR INSERT
  WITH CHECK (
    created_by = context.acting_user()
    AND (
      space = context.acting_user()
      OR context.my_circle_access(space) >= 2
    )
  );

DROP POLICY IF EXISTS rls_items_update ON context.items;
CREATE POLICY rls_items_update ON context.items
  FOR UPDATE
  USING (context.my_item_access(id) >= 2)
  WITH CHECK (
    context.my_item_access(id) >= 2
    AND (
      space = context.acting_user()
      OR context.my_circle_access(space) >= 2
      OR space = context.item_current_space(id)
    )
  );

-- 5.2 context.circles
DROP POLICY IF EXISTS rls_circles_select ON context.circles;
CREATE POLICY rls_circles_select ON context.circles
  FOR SELECT
  USING (
    context.my_circle_member_exists(name)
    OR (NOT acl_ready AND created_by = context.acting_user())
  );

DROP POLICY IF EXISTS rls_circles_insert ON context.circles;
CREATE POLICY rls_circles_insert ON context.circles
  FOR INSERT
  WITH CHECK (created_by = context.acting_user());

-- 5.3 context.circle_members (keyed on user_id UUID)
DROP POLICY IF EXISTS rls_circle_members_update ON context.circle_members;
CREATE POLICY rls_circle_members_update ON context.circle_members
  FOR UPDATE
  USING (
    (context.my_circle_access(circle) = 3 AND role <> 'owner')
    OR (
      user_id = context.acting_user_id()
      AND context.my_is_enabled()
      AND role = 'owner'
      AND context.my_circle_access(circle) = 3
    )
  )
  WITH CHECK (role IN ('owner', 'write', 'read'));

DROP POLICY IF EXISTS rls_circle_members_delete ON context.circle_members;
CREATE POLICY rls_circle_members_delete ON context.circle_members
  FOR DELETE
  USING (
    (context.my_circle_access(circle) = 3 AND role <> 'owner')
    OR (user_id = context.acting_user_id() AND context.my_is_enabled())
  );

-- 5.4 context.item_members (keyed on user_id UUID)
DROP POLICY IF EXISTS rls_item_members_update ON context.item_members;
CREATE POLICY rls_item_members_update ON context.item_members
  FOR UPDATE
  USING (
    (context.my_item_access(item_id) = 3 AND role <> 'owner')
    OR (
      user_id = context.acting_user_id()
      AND context.my_is_enabled()
      AND role = 'owner'
      AND context.my_item_access(item_id) = 3
    )
  )
  WITH CHECK (role IN ('owner', 'write', 'read'));

DROP POLICY IF EXISTS rls_item_members_delete ON context.item_members;
CREATE POLICY rls_item_members_delete ON context.item_members
  FOR DELETE
  USING (
    (context.my_item_access(item_id) = 3 AND role <> 'owner')
    OR (user_id = context.acting_user_id() AND context.my_is_enabled())
  );

-- 5.5 vault.secrets (belt-and-suspenders: SQL can_access_vault AND PG vault USAGE AND item ACL)
DROP POLICY IF EXISTS rls_vault_secrets_select ON vault.secrets;
CREATE POLICY rls_vault_secrets_select ON vault.secrets
  FOR SELECT
  USING (
    context.my_can_access_vault()
    AND pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE')
    AND context.my_item_access(item_id) >= 1
  );

DROP POLICY IF EXISTS rls_vault_secrets_insert ON vault.secrets;
CREATE POLICY rls_vault_secrets_insert ON vault.secrets
  FOR INSERT
  WITH CHECK (
    context.my_can_access_vault()
    AND pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE')
    AND context.my_item_access(item_id) >= 2
  );

DROP POLICY IF EXISTS rls_vault_secrets_update ON vault.secrets;
CREATE POLICY rls_vault_secrets_update ON vault.secrets
  FOR UPDATE
  USING (
    context.my_can_access_vault()
    AND pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE')
    AND context.my_item_access(item_id) >= 2
  )
  WITH CHECK (
    context.my_can_access_vault()
    AND pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE')
    AND context.my_item_access(item_id) >= 2
  );

-- 5.6 vault.files (belt-and-suspenders)
DROP POLICY IF EXISTS rls_vault_files_select ON vault.files;
CREATE POLICY rls_vault_files_select ON vault.files
  FOR SELECT
  USING (
    context.my_can_access_vault()
    AND pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE')
    AND context.my_item_access(item_id) >= 1
  );

DROP POLICY IF EXISTS rls_vault_files_insert ON vault.files;
CREATE POLICY rls_vault_files_insert ON vault.files
  FOR INSERT
  WITH CHECK (
    context.my_can_access_vault()
    AND pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE')
    AND context.my_item_access(item_id) >= 2
  );

DROP POLICY IF EXISTS rls_vault_files_update ON vault.files;
CREATE POLICY rls_vault_files_update ON vault.files
  FOR UPDATE
  USING (
    context.my_can_access_vault()
    AND pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE')
    AND context.my_item_access(item_id) >= 2
  )
  WITH CHECK (
    context.my_can_access_vault()
    AND pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE')
    AND context.my_item_access(item_id) >= 2
  );

-- 5.7 vault.secret_versions (belt-and-suspenders)
DROP POLICY IF EXISTS rls_vault_secret_versions_select ON vault.secret_versions;
CREATE POLICY rls_vault_secret_versions_select ON vault.secret_versions
  FOR SELECT
  USING (
    context.my_can_access_vault()
    AND pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE')
    AND context.my_item_access(item_id) >= 1
    AND version >= context.my_secret_from_version(item_id)
  );

-- 5.8 context.audit_log (preserves ALL branches incl. two-sided context.item_links + vault + user_id-bound user/invite/identity)
DROP POLICY IF EXISTS rls_audit_log_select ON context.audit_log;
CREATE POLICY rls_audit_log_select ON context.audit_log
  FOR SELECT
  USING (
    CASE
      WHEN table_name IN ('context.circles', 'context.circle_members') THEN
        context.my_circle_member_exists(space)

      WHEN table_name = 'context.items' THEN
        context.my_item_access(item_id) >= 1
        AND (
          context.my_item_from_version(item_id) = 1
          OR item_version > context.my_item_from_version(item_id)
          OR (
            item_version = context.my_item_from_version(item_id)
            AND (old_data IS NULL OR COALESCE((old_data->>'redacted')::BOOLEAN, FALSE) = TRUE)
          )
        )

      WHEN table_name = 'vault.secrets' THEN
        context.my_can_access_vault()
        AND pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE')
        AND context.my_item_access(item_id) >= 1
        AND (
          context.my_secret_from_version(item_id) = 1
          OR COALESCE(item_version, 0) >= context.my_secret_from_version(item_id)
          OR (action = 'READ' AND changed_at >= context.my_item_added_at(item_id))
        )

      WHEN table_name = 'vault.files' THEN
        context.my_can_access_vault()
        AND pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE')
        AND context.my_item_access(item_id) >= 1
        AND (
          context.my_item_from_version(item_id) = 1
          OR changed_at >= context.my_item_added_at(item_id)
        )

      WHEN table_name IN ('context.item_members', 'context.item_circles') THEN
        context.my_item_access(item_id) >= 1
        AND (
          context.my_item_from_version(item_id) = 1
          OR changed_at >= context.my_item_added_at(item_id)
        )

      WHEN table_name = 'context.item_links' THEN
        context.my_item_access(item_id) >= 1
        AND context.my_item_access(
          COALESCE((new_data->>'to_id')::UUID, (old_data->>'to_id')::UUID)
        ) >= 1
        AND (
          context.my_item_from_version(item_id) = 1
          OR changed_at >= context.my_item_added_at(item_id)
        )
        AND (
          context.my_item_from_version(
            COALESCE((new_data->>'to_id')::UUID, (old_data->>'to_id')::UUID)
          ) = 1
          OR changed_at >= context.my_item_added_at(
            COALESCE((new_data->>'to_id')::UUID, (old_data->>'to_id')::UUID)
          )
        )

      WHEN table_name IN ('context.users', 'mcp.user_invites', 'mcp.user_identities') THEN
        context.my_is_admin()
        OR (
          context.my_is_enabled()
          AND COALESCE(
            NULLIF(new_data->>'user_id', ''),
            NULLIF(old_data->>'user_id', '')
          ) = context.acting_user_id()::TEXT
        )

      ELSE FALSE
    END
  );

-- ============================================================================
-- 6. SECURITY DEFINER Admin, Session Revocation, Invite & Provisioning RPCs (11 RPCs)
-- ============================================================================

-- 6.1 context.admin_list_users()
CREATE OR REPLACE FUNCTION context.admin_list_users()
RETURNS TABLE (
  user_id            UUID,
  username           TEXT,
  display_name       TEXT,
  can_access_vault   BOOLEAN,
  is_admin           BOOLEAN,
  enabled            BOOLEAN,
  tokens_valid_after TIMESTAMPTZ,
  created_at         TIMESTAMPTZ,
  updated_at         TIMESTAMPTZ,
  identities         JSONB,
  active_invites     JSONB
)
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, context, mcp AS $$
DECLARE
  v_caller_id UUID := context._acting_enabled_user_id();
BEGIN
  IF v_caller_id IS NULL OR NOT context.my_is_admin() THEN
    RAISE EXCEPTION 'Admin access required'
      USING ERRCODE = '42501', DETAIL = 'admin_access_required';
  END IF;

  RETURN QUERY
  SELECT
    u.id AS user_id,
    u.username,
    u.display_name,
    u.can_access_vault,
    u.is_admin,
    u.enabled,
    u.tokens_valid_after,
    u.created_at,
    u.updated_at,
    COALESCE((
      SELECT jsonb_agg(
        jsonb_build_object(
          'issuer',        ui.issuer,
          'subject',       ui.subject,
          'email',         ui.email,
          'created_at',    ui.created_at,
          'last_login_at', ui.last_login_at
        )
        ORDER BY ui.created_at ASC, ui.issuer ASC, ui.subject ASC
      )
      FROM mcp.user_identities ui
      WHERE ui.user_id = u.id
    ), '[]'::jsonb) AS identities,
    COALESCE((
      SELECT jsonb_agg(
        jsonb_build_object(
          'id',              inv.id,
          'created_by',      inv.created_by,
          'starter_circles', to_jsonb(inv.starter_circles),
          'expires_at',      inv.expires_at,
          'created_at',      inv.created_at
        )
        ORDER BY inv.created_at DESC, inv.id DESC
      )
      FROM mcp.user_invites inv
      WHERE inv.user_id = u.id
        AND inv.redeemed_at IS NULL
        AND inv.revoked_at IS NULL
        AND inv.expires_at > now()
    ), '[]'::jsonb) AS active_invites
  FROM context.users u
  ORDER BY u.username ASC;
END;
$$;

-- 6.2 context.admin_create_user(...)
CREATE OR REPLACE FUNCTION context.admin_create_user(
  p_username         TEXT,
  p_display_name     TEXT DEFAULT '',
  p_can_access_vault BOOLEAN DEFAULT FALSE,
  p_is_admin         BOOLEAN DEFAULT FALSE
)
RETURNS context.users
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, context, mcp AS $$
DECLARE
  v_caller_id UUID := context._acting_enabled_user_id();
  v_username  TEXT := lower(btrim(COALESCE(p_username, '')));
  v_row       context.users;
BEGIN
  IF v_caller_id IS NULL OR NOT context.my_is_admin() THEN
    RAISE EXCEPTION 'Admin access required'
      USING ERRCODE = '42501', DETAIL = 'admin_access_required';
  END IF;

  -- Serialize admin-set mutations under shared transaction advisory lock 7102
  PERFORM pg_catalog.pg_advisory_xact_lock(7102::BIGINT);

  -- Re-check caller admin status after acquiring 7102 to prevent TOCTOU demotion races
  IF NOT context.my_is_admin() THEN
    RAISE EXCEPTION 'Admin access required'
      USING ERRCODE = '42501', DETAIL = 'admin_access_required';
  END IF;

  INSERT INTO context.users (username, display_name, can_access_vault, is_admin, enabled)
  VALUES (
    v_username,
    btrim(COALESCE(p_display_name, '')),
    COALESCE(p_can_access_vault, FALSE),
    COALESCE(p_is_admin, FALSE),
    TRUE
  )
  RETURNING * INTO v_row;

  RETURN v_row;
END;
$$;

-- 6.3 context.admin_update_user(...) (targets immutable p_user_id UUID; supports optional p_new_username rename)
CREATE OR REPLACE FUNCTION context.admin_update_user(
  p_user_id          UUID,
  p_display_name     TEXT DEFAULT NULL,
  p_can_access_vault BOOLEAN DEFAULT NULL,
  p_is_admin         BOOLEAN DEFAULT NULL,
  p_enabled          BOOLEAN DEFAULT NULL,
  p_new_username     TEXT DEFAULT NULL
)
RETURNS context.users
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, context, mcp AS $$
DECLARE
  v_caller_id    UUID := context._acting_enabled_user_id();
  v_caller       TEXT := context.acting_user();
  v_app          TEXT := NULLIF(COALESCE(NULLIF(btrim(COALESCE(pg_catalog.current_setting('lifecontext.actor', true), '')), ''), NULLIF(btrim(COALESCE(pg_catalog.current_setting('application_name', true), '')), '')), '');
  v_reason       TEXT := NULLIF(btrim(COALESCE(pg_catalog.current_setting('lifecontext.reason', true), '')), '');
  v_old          context.users;
  v_row          context.users;
  v_new_username TEXT;
  v_new_display  TEXT;
  v_new_vault    BOOLEAN;
  v_new_admin    BOOLEAN;
  v_new_enabled  BOOLEAN;
  v_new_tva      TIMESTAMPTZ;
  v_other_admins BIGINT;
  v_family_id    UUID;
  v_inv          RECORD;
BEGIN
  IF v_caller_id IS NULL OR v_caller IS NULL OR NOT context.my_is_admin() THEN
    RAISE EXCEPTION 'Admin access required'
      USING ERRCODE = '42501', DETAIL = 'admin_access_required';
  END IF;

  IF p_user_id IS NULL THEN
    RAISE EXCEPTION 'User not found'
      USING ERRCODE = 'P0002', DETAIL = 'user_not_found';
  END IF;

  -- Serialize all admin-set mutations BEFORE inspecting context.users rows
  PERFORM pg_catalog.pg_advisory_xact_lock(7102::BIGINT);

  -- Re-check caller admin status after acquiring 7102 to prevent TOCTOU demotion races
  IF NOT context.my_is_admin() THEN
    RAISE EXCEPTION 'Admin access required'
      USING ERRCODE = '42501', DETAIL = 'admin_access_required';
  END IF;

  SELECT * INTO v_old
  FROM context.users
  WHERE id = p_user_id
  FOR UPDATE;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'User % not found', p_user_id
      USING ERRCODE = 'P0002', DETAIL = 'user_not_found';
  END IF;

  v_new_username := CASE
    WHEN p_new_username IS NULL THEN v_old.username
    ELSE lower(btrim(p_new_username))
  END;
  v_new_display := COALESCE(btrim(p_display_name), v_old.display_name);
  v_new_vault   := COALESCE(p_can_access_vault, v_old.can_access_vault);
  v_new_admin   := COALESCE(p_is_admin, v_old.is_admin);
  v_new_enabled := COALESCE(p_enabled, v_old.enabled);
  v_new_tva     := v_old.tokens_valid_after;

  -- Iron Admin Rule 2: no peer-admin demotion, disable, vault revocation, or username rename
  IF v_old.is_admin
     AND v_old.id <> v_caller_id
     AND (
       NOT v_new_admin
       OR (v_old.enabled AND NOT v_new_enabled)
       OR (v_old.can_access_vault AND NOT v_new_vault)
       OR v_new_username IS DISTINCT FROM v_old.username
     ) THEN
    RAISE EXCEPTION 'Cannot demote, disable, rename, or revoke vault access of another admin (%)' , v_old.username
      USING ERRCODE = '42501', DETAIL = 'cannot_modify_co_admin';
  END IF;

  -- Iron Admin Rule 3: last enabled admin protected
  IF (v_old.is_admin AND v_old.enabled) AND NOT (v_new_admin AND v_new_enabled) THEN
    SELECT COUNT(*) FILTER (WHERE is_admin AND enabled AND id <> v_old.id)
    INTO v_other_admins
    FROM context.users;

    IF v_other_admins = 0 THEN
      RAISE EXCEPTION 'Cannot demote or disable the last enabled admin (%)' , v_old.username
        USING ERRCODE = '23514', DETAIL = 'last_admin_protected';
    END IF;
  END IF;

  -- Disabling an account atomically cuts off tokens, revokes refresh tokens, and revokes pending invites
  IF v_old.enabled AND NOT v_new_enabled THEN
    v_new_tva := CASE
      WHEN v_old.tokens_valid_after >= date_trunc('second', now())
      THEN GREATEST(date_trunc('second', v_old.tokens_valid_after) + interval '1 second', now())
      ELSE GREATEST(v_old.tokens_valid_after, now())
    END;

    -- Acquire per-family advisory locks in deterministic order to serialize with rotate_refresh_token
    FOR v_family_id IN
      SELECT DISTINCT rt.family_id
      FROM mcp.refresh_tokens rt
      WHERE rt.user_id = v_old.id
        AND rt.revoked_at IS NULL
      ORDER BY rt.family_id ASC
    LOOP
      PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(v_family_id::text, 1818451826::BIGINT)
      );
    END LOOP;

    UPDATE mcp.refresh_tokens
    SET revoked_at = now()
    WHERE user_id = v_old.id
      AND revoked_at IS NULL;

    FOR v_inv IN
      UPDATE mcp.user_invites
      SET revoked_at = now()
      WHERE user_id = v_old.id
        AND redeemed_at IS NULL
        AND revoked_at IS NULL
      RETURNING id, starter_circles, expires_at
    LOOP
      INSERT INTO context.audit_log (
        table_name, action, item_id, item_version, space,
        changed_by, actor_app, change_reason, changed_fields, old_data, new_data
      )
      VALUES (
        'mcp.user_invites', 'UPDATE', NULL, NULL, v_new_username,
        v_caller, v_app, COALESCE(v_reason, 'Revoked when user disabled'),
        ARRAY['status'],
        jsonb_build_object('user_id', v_old.id, 'invite_id', v_inv.id, 'status', 'pending'),
        jsonb_build_object(
          'user_id',         v_old.id,
          'invite_id',       v_inv.id,
          'starter_circles', to_jsonb(v_inv.starter_circles),
          'expires_at',      v_inv.expires_at,
          'status',          'revoked'
        )
      );
    END LOOP;
  END IF;

  -- Updating username automatically fires trg_users_after_rename_space_sync to sync context.items.space
  UPDATE context.users
  SET username           = v_new_username,
      display_name       = v_new_display,
      can_access_vault   = v_new_vault,
      is_admin           = v_new_admin,
      enabled            = v_new_enabled,
      tokens_valid_after = v_new_tva
  WHERE id = v_old.id
  RETURNING * INTO v_row;

  RETURN v_row;
END;
$$;

-- 6.4 context.revoke_user_sessions(p_user_id UUID)
CREATE OR REPLACE FUNCTION context.revoke_user_sessions(p_user_id UUID)
RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, context, mcp AS $$
DECLARE
  v_raw_id    UUID := context.acting_user_id();
  v_caller_id UUID := context._acting_enabled_user_id();
  v_family_id UUID;
  v_revoked   BIGINT;
BEGIN
  IF v_raw_id IS NULL THEN
    RAISE EXCEPTION 'permission denied: lifecontext.user_id is not set'
      USING ERRCODE = '42501';
  END IF;

  IF v_caller_id IS NULL THEN
    RAISE EXCEPTION 'User account is disabled'
      USING ERRCODE = '42501', DETAIL = 'user_disabled';
  END IF;

  IF p_user_id IS NULL THEN
    RAISE EXCEPTION 'User not found'
      USING ERRCODE = 'P0002', DETAIL = 'user_not_found';
  END IF;

  IF p_user_id <> v_caller_id AND NOT context.my_is_admin() THEN
    RAISE EXCEPTION 'Admin access required'
      USING ERRCODE = '42501', DETAIL = 'admin_access_required';
  END IF;

  PERFORM 1 FROM context.users WHERE id = p_user_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'User % not found', p_user_id
      USING ERRCODE = 'P0002', DETAIL = 'user_not_found';
  END IF;

  UPDATE context.users
  SET tokens_valid_after = CASE
    WHEN tokens_valid_after >= date_trunc('second', now())
    THEN GREATEST(date_trunc('second', tokens_valid_after) + interval '1 second', now())
    ELSE GREATEST(tokens_valid_after, now())
  END
  WHERE id = p_user_id;

  -- Acquire per-family advisory locks in deterministic order to serialize with rotate_refresh_token
  FOR v_family_id IN
    SELECT DISTINCT rt.family_id
    FROM mcp.refresh_tokens rt
    WHERE rt.user_id = p_user_id
      AND rt.revoked_at IS NULL
    ORDER BY rt.family_id ASC
  LOOP
    PERFORM pg_catalog.pg_advisory_xact_lock(
      pg_catalog.hashtextextended(v_family_id::text, 1818451826::BIGINT)
    );
  END LOOP;

  UPDATE mcp.refresh_tokens
  SET revoked_at = now()
  WHERE user_id = p_user_id
    AND revoked_at IS NULL;
  GET DIAGNOSTICS v_revoked = ROW_COUNT;

  RETURN v_revoked;
END;
$$;

-- 6.5 context.admin_create_invite(...)
CREATE OR REPLACE FUNCTION context.admin_create_invite(
  p_token_hash      BYTEA,
  p_user_id         UUID,
  p_starter_circles TEXT[] DEFAULT '{}',
  p_ttl_seconds     INTEGER DEFAULT 86400
)
RETURNS TABLE (
  invite_id       UUID,
  user_id         UUID,
  username        TEXT,
  starter_circles TEXT[],
  expires_at      TIMESTAMPTZ
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, context, mcp AS $$
DECLARE
  v_caller_id    UUID := context._acting_enabled_user_id();
  v_caller       TEXT := context.acting_user();
  v_app          TEXT := NULLIF(COALESCE(NULLIF(btrim(COALESCE(pg_catalog.current_setting('lifecontext.actor', true), '')), ''), NULLIF(btrim(COALESCE(pg_catalog.current_setting('application_name', true), '')), '')), '');
  v_reason       TEXT := NULLIF(btrim(COALESCE(pg_catalog.current_setting('lifecontext.reason', true), '')), '');
  v_username     TEXT;
  v_enabled      BOOLEAN;
  v_target_admin BOOLEAN;
  v_user_cnt     BIGINT;
  v_global_cnt   BIGINT;
  v_circles      TEXT[];
  v_circle       TEXT;
  v_expires      TIMESTAMPTZ;
  v_invite_id    UUID;
BEGIN
  IF v_caller_id IS NULL OR v_caller IS NULL OR NOT context.my_is_admin() THEN
    RAISE EXCEPTION 'Admin access required'
      USING ERRCODE = '42501', DETAIL = 'admin_access_required';
  END IF;

  IF p_token_hash IS NULL OR octet_length(p_token_hash) <> 32 THEN
    RAISE EXCEPTION 'Invite token hash must be 32 bytes'
      USING ERRCODE = '22023';
  END IF;

  IF p_ttl_seconds IS NULL OR p_ttl_seconds < 60 OR p_ttl_seconds > 604800 THEN
    RAISE EXCEPTION 'Invite TTL must be between 60 and 604800 seconds'
      USING ERRCODE = '22023';
  END IF;

  IF p_user_id IS NULL THEN
    RAISE EXCEPTION 'User not found'
      USING ERRCODE = 'P0002', DETAIL = 'user_not_found';
  END IF;

  -- Serialize invite cap enforcement
  PERFORM pg_catalog.pg_advisory_xact_lock(7103::BIGINT);

  IF NOT context.my_is_admin() THEN
    RAISE EXCEPTION 'Admin access required'
      USING ERRCODE = '42501', DETAIL = 'admin_access_required';
  END IF;

  SELECT u.username, u.enabled, u.is_admin INTO v_username, v_enabled, v_target_admin
  FROM context.users u
  WHERE u.id = p_user_id
  FOR SHARE;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'User % not found', p_user_id
      USING ERRCODE = 'P0002', DETAIL = 'user_not_found';
  END IF;

  IF NOT v_enabled THEN
    RAISE EXCEPTION 'Cannot create invite for disabled user %', v_username
      USING ERRCODE = '42501', DETAIL = 'user_disabled';
  END IF;

  -- Iron Admin Rule 2: block co-admin account takeover via invite once linked
  IF v_target_admin
     AND p_user_id <> v_caller_id
     AND EXISTS (
       SELECT 1 FROM mcp.user_identities ui WHERE ui.user_id = p_user_id
     ) THEN
    RAISE EXCEPTION 'Cannot create invite for linked co-admin %', v_username
      USING ERRCODE = '42501', DETAIL = 'cannot_modify_co_admin';
  END IF;

  SELECT
    COUNT(*) FILTER (WHERE inv.user_id = p_user_id),
    COUNT(*)
  INTO v_user_cnt, v_global_cnt
  FROM mcp.user_invites inv
  WHERE inv.redeemed_at IS NULL
    AND inv.revoked_at IS NULL
    AND inv.expires_at > now();

  IF v_user_cnt >= 5 OR v_global_cnt >= 100 THEN
    RAISE EXCEPTION 'Active invite limit exceeded'
      USING ERRCODE = '23514', DETAIL = 'invite_limit_exceeded';
  END IF;

  v_circles := COALESCE(ARRAY(
    SELECT DISTINCT lower(btrim(c))
    FROM unnest(COALESCE(p_starter_circles, '{}'::TEXT[])) AS c
    WHERE btrim(c) <> ''
    ORDER BY 1 ASC
  ), '{}'::TEXT[]);

  -- Iron Admin Rule 4: calling admin MUST own every active starter circle
  FOREACH v_circle IN ARRAY v_circles LOOP
    IF NOT EXISTS (
      SELECT 1 FROM context.circles c
      WHERE c.name = v_circle AND c.archived_at IS NULL
    ) OR context._circle_access_for_user(v_circle, v_caller_id) < 3 THEN
      RAISE EXCEPTION 'Admin must own active starter circle %', v_circle
        USING ERRCODE = '42501', DETAIL = 'owner_access_required';
    END IF;
  END LOOP;

  v_expires := now() + make_interval(secs => p_ttl_seconds);

  INSERT INTO mcp.user_invites (token_hash, user_id, created_by, created_by_user_id, starter_circles, expires_at)
  VALUES (p_token_hash, p_user_id, v_caller, v_caller_id, v_circles, v_expires)
  RETURNING id INTO v_invite_id;

  -- Non-secret audit row (NEVER logs token_hash or raw token)
  INSERT INTO context.audit_log (
    table_name, action, item_id, item_version, space,
    changed_by, actor_app, change_reason, changed_fields, old_data, new_data
  )
  VALUES (
    'mcp.user_invites', 'INSERT', NULL, NULL, v_username,
    v_caller, v_app, v_reason,
    ARRAY['expires_at', 'invite_id', 'starter_circles', 'status', 'user_id'],
    NULL,
    jsonb_build_object(
      'user_id',         p_user_id,
      'invite_id',       v_invite_id,
      'starter_circles', to_jsonb(v_circles),
      'expires_at',      v_expires,
      'status',          'pending'
    )
  );

  RETURN QUERY SELECT v_invite_id, p_user_id, v_username, v_circles, v_expires;
END;
$$;

-- 6.6 context.admin_revoke_invite(p_invite_id UUID)
CREATE OR REPLACE FUNCTION context.admin_revoke_invite(p_invite_id UUID)
RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, context, mcp AS $$
DECLARE
  v_caller_id UUID := context._acting_enabled_user_id();
  v_caller    TEXT := context.acting_user();
  v_app       TEXT := NULLIF(COALESCE(NULLIF(btrim(COALESCE(pg_catalog.current_setting('lifecontext.actor', true), '')), ''), NULLIF(btrim(COALESCE(pg_catalog.current_setting('application_name', true), '')), '')), '');
  v_reason    TEXT := NULLIF(btrim(COALESCE(pg_catalog.current_setting('lifecontext.reason', true), '')), '');
  v_inv       RECORD;
  v_username  TEXT;
BEGIN
  IF v_caller_id IS NULL OR v_caller IS NULL OR NOT context.my_is_admin() THEN
    RAISE EXCEPTION 'Admin access required'
      USING ERRCODE = '42501', DETAIL = 'admin_access_required';
  END IF;

  IF p_invite_id IS NULL THEN
    RETURN FALSE;
  END IF;

  UPDATE mcp.user_invites
  SET revoked_at = now()
  WHERE id = p_invite_id
    AND redeemed_at IS NULL
    AND revoked_at IS NULL
  RETURNING id, user_id, starter_circles, expires_at INTO v_inv;

  IF NOT FOUND THEN
    RETURN FALSE;
  END IF;

  SELECT u.username INTO v_username FROM context.users u WHERE u.id = v_inv.user_id;

  INSERT INTO context.audit_log (
    table_name, action, item_id, item_version, space,
    changed_by, actor_app, change_reason, changed_fields, old_data, new_data
  )
  VALUES (
    'mcp.user_invites', 'UPDATE', NULL, NULL, COALESCE(v_username, v_inv.user_id::TEXT),
    v_caller, v_app, v_reason,
    ARRAY['status'],
    jsonb_build_object('user_id', v_inv.user_id, 'invite_id', v_inv.id, 'status', 'pending'),
    jsonb_build_object(
      'user_id',         v_inv.user_id,
      'invite_id',       v_inv.id,
      'starter_circles', to_jsonb(v_inv.starter_circles),
      'expires_at',      v_inv.expires_at,
      'status',          'revoked'
    )
  );

  RETURN TRUE;
END;
$$;

-- 6.7 context.admin_unlink_identity(p_user_id UUID, p_issuer TEXT, p_subject TEXT)
CREATE OR REPLACE FUNCTION context.admin_unlink_identity(
  p_user_id UUID,
  p_issuer  TEXT,
  p_subject TEXT
)
RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, context, mcp AS $$
DECLARE
  v_caller_id      UUID := context._acting_enabled_user_id();
  v_caller         TEXT := context.acting_user();
  v_app            TEXT := NULLIF(COALESCE(NULLIF(btrim(COALESCE(pg_catalog.current_setting('lifecontext.actor', true), '')), ''), NULLIF(btrim(COALESCE(pg_catalog.current_setting('application_name', true), '')), '')), '');
  v_reason         TEXT := NULLIF(btrim(COALESCE(pg_catalog.current_setting('lifecontext.reason', true), '')), '');
  v_issuer         TEXT := btrim(COALESCE(p_issuer, ''));
  v_subject        TEXT := btrim(COALESCE(p_subject, ''));
  v_username       TEXT;
  v_target_admin   BOOLEAN;
  v_target_enabled BOOLEAN;
  v_other_admins   BIGINT;
  v_remaining_ids  BIGINT;
  v_family_id      UUID;
  v_deleted        INTEGER;
BEGIN
  IF v_caller_id IS NULL OR v_caller IS NULL OR NOT context.my_is_admin() THEN
    RAISE EXCEPTION 'Admin access required'
      USING ERRCODE = '42501', DETAIL = 'admin_access_required';
  END IF;

  IF p_user_id IS NULL THEN
    RETURN FALSE;
  END IF;

  -- Serialize with admin-set mutations under shared advisory lock 7102
  PERFORM pg_catalog.pg_advisory_xact_lock(7102::BIGINT);

  -- Re-check caller admin status after acquiring 7102 to prevent TOCTOU demotion races
  IF NOT context.my_is_admin() THEN
    RAISE EXCEPTION 'Admin access required'
      USING ERRCODE = '42501', DETAIL = 'admin_access_required';
  END IF;

  SELECT u.username, u.is_admin, u.enabled
  INTO v_username, v_target_admin, v_target_enabled
  FROM context.users u
  WHERE u.id = p_user_id
  FOR UPDATE;

  IF NOT FOUND THEN
    RETURN FALSE;
  END IF;

  -- Iron Admin Rule 2: no peer-admin identity unlink
  IF v_target_admin AND p_user_id <> v_caller_id THEN
    RAISE EXCEPTION 'Cannot unlink identity of another admin (%)' , v_username
      USING ERRCODE = '42501', DETAIL = 'cannot_modify_co_admin';
  END IF;

  -- Iron Admin Rule 3: prevent last enabled admin from unlinking their last OIDC identity
  IF v_target_admin AND v_target_enabled THEN
    IF EXISTS (
      SELECT 1
      FROM mcp.user_identities ui
      WHERE ui.user_id = p_user_id
        AND ui.issuer = v_issuer
        AND ui.subject = v_subject
    ) THEN
      SELECT COUNT(*) FILTER (WHERE is_admin AND enabled AND id <> p_user_id)
      INTO v_other_admins
      FROM context.users;

      SELECT COUNT(*)
      INTO v_remaining_ids
      FROM mcp.user_identities ui
      WHERE ui.user_id = p_user_id
        AND NOT (ui.issuer = v_issuer AND ui.subject = v_subject);

      IF v_other_admins = 0 AND v_remaining_ids = 0 THEN
        RAISE EXCEPTION 'Cannot unlink the last OIDC identity of the last enabled admin (%)' , v_username
          USING ERRCODE = '23514', DETAIL = 'last_admin_protected';
      END IF;
    END IF;
  END IF;

  DELETE FROM mcp.user_identities
  WHERE user_id = p_user_id
    AND issuer = v_issuer
    AND subject = v_subject;
  GET DIAGNOSTICS v_deleted = ROW_COUNT;

  IF v_deleted = 0 THEN
    RETURN FALSE;
  END IF;

  -- Acquire per-family advisory locks in deterministic order to serialize with rotate_refresh_token
  FOR v_family_id IN
    SELECT DISTINCT rt.family_id
    FROM mcp.refresh_tokens rt
    WHERE rt.user_id = p_user_id
      AND rt.oidc_issuer = v_issuer
      AND rt.oidc_subject = v_subject
      AND rt.revoked_at IS NULL
    ORDER BY rt.family_id ASC
  LOOP
    PERFORM pg_catalog.pg_advisory_xact_lock(
      pg_catalog.hashtextextended(v_family_id::text, 1818451826::BIGINT)
    );
  END LOOP;

  UPDATE mcp.refresh_tokens
  SET revoked_at = now()
  WHERE user_id = p_user_id
    AND oidc_issuer = v_issuer
    AND oidc_subject = v_subject
    AND revoked_at IS NULL;

  -- Non-secret audit row (NEVER logs email)
  INSERT INTO context.audit_log (
    table_name, action, item_id, item_version, space,
    changed_by, actor_app, change_reason, changed_fields, old_data, new_data
  )
  VALUES (
    'mcp.user_identities', 'DELETE', NULL, NULL, v_username,
    v_caller, v_app, v_reason,
    ARRAY['issuer', 'subject'],
    jsonb_build_object('user_id', p_user_id, 'issuer', v_issuer, 'subject', v_subject),
    NULL
  );

  RETURN TRUE;
END;
$$;

-- 6.8 mcp.bind_legacy_issuer(p_issuer TEXT)
CREATE OR REPLACE FUNCTION mcp.bind_legacy_issuer(p_issuer TEXT)
RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, context, mcp AS $$
DECLARE
  v_issuer    TEXT := btrim(COALESCE(p_issuer, ''));
  v_dedup_cnt BIGINT;
  v_id_cnt    BIGINT;
  v_rt_cnt    BIGINT;
BEGIN
  IF v_issuer = ''
     OR v_issuer = '__legacy__'
     OR v_issuer !~ '^https?://[^[:space:]]+$' THEN
    RAISE EXCEPTION 'Invalid OIDC issuer: must be a non-empty http(s) URL'
      USING ERRCODE = '22023';
  END IF;

  -- Drop same-user legacy duplicates before renaming so one pre-bound user never blocks the batch.
  -- Cross-user (v_issuer, subject) conflicts still fail safely with 23505.
  DELETE FROM mcp.user_identities l
  USING mcp.user_identities c
  WHERE l.issuer = '__legacy__'
    AND c.issuer = v_issuer
    AND c.subject = l.subject
    AND c.user_id = l.user_id;
  GET DIAGNOSTICS v_dedup_cnt = ROW_COUNT;

  UPDATE mcp.user_identities
  SET issuer = v_issuer
  WHERE issuer = '__legacy__';
  GET DIAGNOSTICS v_id_cnt = ROW_COUNT;

  UPDATE mcp.refresh_tokens
  SET oidc_issuer = v_issuer
  WHERE oidc_issuer = '__legacy__';
  GET DIAGNOSTICS v_rt_cnt = ROW_COUNT;

  RETURN v_dedup_cnt + v_id_cnt + v_rt_cnt;
END;
$$;

-- 6.9 mcp.touch_identity_login(p_issuer TEXT, p_subject TEXT, p_email TEXT DEFAULT NULL)
CREATE OR REPLACE FUNCTION mcp.touch_identity_login(
  p_issuer  TEXT,
  p_subject TEXT,
  p_email   TEXT DEFAULT NULL
)
RETURNS VOID
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, context, mcp AS $$
DECLARE
  v_issuer  TEXT := btrim(COALESCE(p_issuer, ''));
  v_subject TEXT := btrim(COALESCE(p_subject, ''));
  v_email   TEXT := NULLIF(left(btrim(COALESCE(p_email, '')), 320), '');
BEGIN
  IF v_issuer = '' OR v_subject = '' THEN
    RETURN;
  END IF;

  UPDATE mcp.user_identities
  SET last_login_at = now(),
      email         = COALESCE(v_email, email)
  WHERE issuer = v_issuer
    AND subject = v_subject;
END;
$$;

-- 6.10 mcp.redeem_invite(p_token_hash BYTEA, p_issuer TEXT, p_subject TEXT, p_email TEXT DEFAULT '')
CREATE OR REPLACE FUNCTION mcp.redeem_invite(
  p_token_hash BYTEA,
  p_issuer     TEXT,
  p_subject    TEXT,
  p_email      TEXT DEFAULT ''
)
RETURNS TABLE (
  user_id          UUID,
  username         TEXT,
  display_name     TEXT,
  can_access_vault BOOLEAN,
  is_admin         BOOLEAN
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, context, mcp AS $$
DECLARE
  v_issuer          TEXT := btrim(COALESCE(p_issuer, ''));
  v_subject         TEXT := btrim(COALESCE(p_subject, ''));
  v_email           TEXT := left(btrim(COALESCE(p_email, '')), 320);
  v_app             TEXT := NULLIF(COALESCE(NULLIF(btrim(COALESCE(pg_catalog.current_setting('lifecontext.actor', true), '')), ''), NULLIF(btrim(COALESCE(pg_catalog.current_setting('application_name', true), '')), '')), '');
  v_reason          TEXT := NULLIF(btrim(COALESCE(pg_catalog.current_setting('lifecontext.reason', true), '')), '');
  v_inv             mcp.user_invites%ROWTYPE;
  v_user            context.users%ROWTYPE;
  v_target_user_id  UUID;
  v_existing_uid    UUID;
  v_inserted        BOOLEAN;
  v_creator_uid     UUID;
  v_creator_name    TEXT;
  v_creator_enabled BOOLEAN;
  v_circle          TEXT;
  v_circle_archived TIMESTAMPTZ;
  v_prev_user_id    TEXT;
BEGIN
  IF p_token_hash IS NULL OR octet_length(p_token_hash) <> 32 THEN
    RAISE EXCEPTION 'Invite is invalid or expired'
      USING ERRCODE = '23514', DETAIL = 'invite_invalid_or_expired';
  END IF;

  IF v_issuer = ''
     OR v_issuer = '__legacy__'
     OR v_issuer !~ '^https?://[^[:space:]]+$'
     OR v_subject = '' THEN
    RAISE EXCEPTION 'Invalid OIDC issuer or subject'
      USING ERRCODE = '22023';
  END IF;

  -- Read target user_id unlocked first so we lock context.users BEFORE mcp.user_invites,
  -- matching context.admin_update_user lock order and preventing AB/BA deadlocks.
  SELECT inv.user_id INTO v_target_user_id
  FROM mcp.user_invites inv
  WHERE inv.token_hash = p_token_hash;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'Invite is invalid or expired'
      USING ERRCODE = '23514', DETAIL = 'invite_invalid_or_expired';
  END IF;

  SELECT u.* INTO v_user
  FROM context.users u
  WHERE u.id = v_target_user_id
  FOR UPDATE;

  SELECT inv.* INTO v_inv
  FROM mcp.user_invites inv
  WHERE inv.token_hash = p_token_hash
  FOR UPDATE;

  IF NOT FOUND
     OR v_inv.redeemed_at IS NOT NULL
     OR v_inv.revoked_at IS NOT NULL
     OR v_inv.expires_at <= now() THEN
    RAISE EXCEPTION 'Invite is invalid or expired'
      USING ERRCODE = '23514', DETAIL = 'invite_invalid_or_expired';
  END IF;

  IF v_user.id IS NULL OR NOT v_user.enabled THEN
    RAISE EXCEPTION 'Target user account is disabled'
      USING ERRCODE = '42501', DETAIL = 'user_disabled';
  END IF;

  -- Check cross-user identity conflict BEFORE mutating invite so rollback leaves invite unconsumed
  SELECT ui.user_id INTO v_existing_uid
  FROM mcp.user_identities ui
  WHERE ui.issuer = v_issuer AND ui.subject = v_subject
  FOR UPDATE;

  IF FOUND AND v_existing_uid <> v_user.id THEN
    RAISE EXCEPTION 'OIDC identity is already linked to another user'
      USING ERRCODE = '23505', DETAIL = 'identity_already_linked';
  END IF;

  -- Guard ON CONFLICT DO UPDATE with WHERE user_id = EXCLUDED.user_id so concurrent
  -- READ COMMITTED redemptions of two users' invites with the same new (issuer, subject)
  -- cannot silently overwrite the first user's row or consume the second user's invite.
  INSERT INTO mcp.user_identities (issuer, subject, user_id, email, last_login_at)
  VALUES (v_issuer, v_subject, v_user.id, v_email, now())
  ON CONFLICT (issuer, subject) DO UPDATE
    SET email         = CASE WHEN EXCLUDED.email <> '' THEN EXCLUDED.email ELSE mcp.user_identities.email END,
        last_login_at = now()
    WHERE mcp.user_identities.user_id = EXCLUDED.user_id
  RETURNING (xmax = 0) INTO v_inserted;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'OIDC identity is already linked to another user'
      USING ERRCODE = '23505', DETAIL = 'identity_already_linked';
  END IF;

  UPDATE mcp.user_invites
  SET redeemed_at = now()
  WHERE token_hash = p_token_hash;

  -- Non-secret audit rows (NEVER logs token_hash, raw token, or email)
  INSERT INTO context.audit_log (
    table_name, action, item_id, item_version, space,
    changed_by, actor_app, change_reason, changed_fields, old_data, new_data
  )
  VALUES (
    'mcp.user_invites', 'UPDATE', NULL, NULL, v_user.username,
    v_user.username, v_app, COALESCE(v_reason, 'Invite redeemed'),
    ARRAY['status'],
    jsonb_build_object('user_id', v_user.id, 'invite_id', v_inv.id, 'status', 'pending'),
    jsonb_build_object(
      'user_id',         v_user.id,
      'invite_id',       v_inv.id,
      'starter_circles', to_jsonb(v_inv.starter_circles),
      'expires_at',      v_inv.expires_at,
      'status',          'redeemed'
    )
  );

  IF v_inserted THEN
    INSERT INTO context.audit_log (
      table_name, action, item_id, item_version, space,
      changed_by, actor_app, change_reason, changed_fields, old_data, new_data
    )
    VALUES (
      'mcp.user_identities', 'INSERT', NULL, NULL, v_user.username,
      v_user.username, v_app, COALESCE(v_reason, 'Identity linked via invite'),
      ARRAY['issuer', 'subject'],
      NULL,
      jsonb_build_object('user_id', v_user.id, 'issuer', v_issuer, 'subject', v_subject)
    );
  END IF;

  -- Apply starter_circles in canonical ORDER BY c ASC without downgrading existing circle owners
  IF cardinality(v_inv.starter_circles) > 0 THEN
    v_creator_uid     := v_inv.created_by_user_id;
    v_creator_name    := v_inv.created_by;
    v_creator_enabled := FALSE;

    IF v_creator_uid IS NOT NULL THEN
      SELECT cu.username, cu.enabled INTO v_creator_name, v_creator_enabled
      FROM context.users cu
      WHERE cu.id = v_creator_uid;
    ELSIF v_inv.created_by IN ('context', 'postgres') THEN
      v_creator_enabled := TRUE;
    ELSE
      SELECT cu.id, cu.username, cu.enabled INTO v_creator_uid, v_creator_name, v_creator_enabled
      FROM context.users cu
      WHERE cu.username = v_inv.created_by;
    END IF;

    IF COALESCE(v_creator_enabled, FALSE) THEN
      v_prev_user_id := pg_catalog.current_setting('lifecontext.user_id', true);
      IF v_creator_uid IS NOT NULL THEN
        PERFORM pg_catalog.set_config('lifecontext.user_id', v_creator_uid::TEXT, true);
      ELSE
        PERFORM pg_catalog.set_config('lifecontext.user_id', '', true);
      END IF;
      BEGIN
        FOR v_circle IN
          SELECT DISTINCT lower(btrim(c))
          FROM unnest(v_inv.starter_circles) AS c
          WHERE btrim(c) <> ''
          ORDER BY 1 ASC
        LOOP
          SELECT c.archived_at INTO v_circle_archived
          FROM context.circles c
          WHERE c.name = v_circle
          FOR SHARE;

          IF FOUND
             AND v_circle_archived IS NULL
             AND (
               v_creator_uid IS NULL
               OR context._circle_access_for_user(v_circle, v_creator_uid) = 3
             ) THEN
            INSERT INTO context.circle_members (circle, user_id, role, invited_by)
            VALUES (v_circle, v_user.id, 'write', v_creator_name)
            ON CONFLICT ON CONSTRAINT circle_members_pkey DO NOTHING;
          END IF;
        END LOOP;
      EXCEPTION WHEN OTHERS THEN
        PERFORM pg_catalog.set_config('lifecontext.user_id', COALESCE(v_prev_user_id, ''), true);
        RAISE;
      END;
      PERFORM pg_catalog.set_config('lifecontext.user_id', COALESCE(v_prev_user_id, ''), true);
    END IF;
  END IF;

  RETURN QUERY SELECT v_user.id, v_user.username, v_user.display_name, v_user.can_access_vault, v_user.is_admin;
END;
$$;

-- 6.11 mcp.provision_oidc_user(...)
CREATE OR REPLACE FUNCTION mcp.provision_oidc_user(
  p_issuer             TEXT,
  p_subject            TEXT,
  p_preferred_username TEXT,
  p_display_name       TEXT,
  p_email              TEXT,
  p_can_access_vault   BOOLEAN DEFAULT FALSE,
  p_starter_circles    TEXT[]  DEFAULT '{}'
)
RETURNS TABLE (
  user_id          UUID,
  username         TEXT,
  display_name     TEXT,
  can_access_vault BOOLEAN,
  is_admin         BOOLEAN,
  enabled          BOOLEAN,
  created          BOOLEAN
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, context, mcp, public AS $$
DECLARE
  v_issuer          TEXT := btrim(COALESCE(p_issuer, ''));
  v_subject         TEXT := btrim(COALESCE(p_subject, ''));
  v_display_name    TEXT := btrim(COALESCE(p_display_name, ''));
  v_email           TEXT := btrim(COALESCE(p_email, ''));
  v_can_vault       BOOLEAN := COALESCE(p_can_access_vault, FALSE);
  v_existing        RECORD;
  v_base            TEXT;
  v_candidate       TEXT;
  v_suffix          INTEGER;
  v_suffix_str      TEXT;
  v_user_id         UUID;
  v_username        TEXT;
  v_circle          TEXT;
  v_circle_archived TIMESTAMPTZ;
  v_prev_user_id    TEXT;
  v_prev_actor      TEXT;
  v_prev_reason     TEXT;
BEGIN
  -- 1. Strict input validation
  IF v_issuer = ''
     OR char_length(v_issuer) > 1024
     OR v_issuer = '__legacy__'
     OR v_issuer ~ '[[:cntrl:]]'
     OR v_issuer !~ '^https?://[^[:space:]]+$' THEN
    RAISE EXCEPTION 'Invalid OIDC issuer'
      USING ERRCODE = '22023';
  END IF;

  IF v_subject = ''
     OR char_length(v_subject) > 255
     OR v_subject ~ '[[:cntrl:]]' THEN
    RAISE EXCEPTION 'Invalid OIDC subject'
      USING ERRCODE = '22023';
  END IF;

  IF char_length(v_display_name) > 120
     OR v_display_name ~ '[[:cntrl:]]' THEN
    RAISE EXCEPTION 'Invalid display name'
      USING ERRCODE = '22023';
  END IF;

  IF char_length(v_email) > 320
     OR v_email ~ '[[:cntrl:]]' THEN
    RAISE EXCEPTION 'Invalid email'
      USING ERRCODE = '22023';
  END IF;

  -- 2. Serialize concurrent logins/provisioning for the same (issuer, subject).
  --    Strict lock partial order: 7105 (per-identity) -> 7104 (slug alloc) -> 7101 (per-name).
  PERFORM pg_catalog.pg_advisory_xact_lock(
    pg_catalog.hashtextextended(v_issuer || chr(31) || v_subject, 7105)
  );

  -- 3. Fast path: check if (issuer, subject) is already bound
  SELECT u.id, u.username, u.display_name, u.can_access_vault, u.is_admin, u.enabled
  INTO v_existing
  FROM mcp.user_identities ui
  JOIN context.users u ON u.id = ui.user_id
  WHERE ui.issuer = v_issuer
    AND ui.subject = v_subject
  FOR UPDATE OF u;

  IF FOUND THEN
    IF NOT v_existing.enabled THEN
      RAISE EXCEPTION 'user account is disabled'
        USING ERRCODE = '42501', DETAIL = 'user_disabled';
    END IF;

    UPDATE mcp.user_identities
    SET last_login_at = now(),
        email         = CASE WHEN v_email <> '' THEN v_email ELSE email END
    WHERE issuer = v_issuer
      AND subject = v_subject;

    RETURN QUERY
    SELECT
      v_existing.id,
      v_existing.username,
      v_existing.display_name,
      v_existing.can_access_vault,
      v_existing.is_admin,
      v_existing.enabled,
      FALSE;
    RETURN;
  END IF;

  -- 4. Acquire global provisioning lock so concurrent slug allocation cannot race or deadlock
  PERFORM pg_catalog.pg_advisory_xact_lock(7104::BIGINT);

  -- Re-check after acquiring 7104 in case mcp.redeem_invite bound this identity concurrently
  SELECT u.id, u.username, u.display_name, u.can_access_vault, u.is_admin, u.enabled
  INTO v_existing
  FROM mcp.user_identities ui
  JOIN context.users u ON u.id = ui.user_id
  WHERE ui.issuer = v_issuer
    AND ui.subject = v_subject
  FOR UPDATE OF u;

  IF FOUND THEN
    IF NOT v_existing.enabled THEN
      RAISE EXCEPTION 'user account is disabled'
        USING ERRCODE = '42501', DETAIL = 'user_disabled';
    END IF;

    UPDATE mcp.user_identities
    SET last_login_at = now(),
        email         = CASE WHEN v_email <> '' THEN v_email ELSE email END
    WHERE issuer = v_issuer
      AND subject = v_subject;

    RETURN QUERY
    SELECT
      v_existing.id,
      v_existing.username,
      v_existing.display_name,
      v_existing.can_access_vault,
      v_existing.is_admin,
      v_existing.enabled,
      FALSE;
    RETURN;
  END IF;

  -- 5. Derive sanitized, non-reserved username slug base (<= 63 chars)
  v_base := lower(public.unaccent(COALESCE(p_preferred_username, '')));
  v_base := regexp_replace(v_base, '[^a-z0-9_]+', '_', 'g');
  v_base := regexp_replace(v_base, '_+', '_', 'g');
  v_base := btrim(v_base, '_');

  IF v_base = '' THEN
    v_base := 'u_user';
  ELSIF v_base !~ '^[a-z]'
        OR v_base LIKE 'space_%'
        OR v_base LIKE 'pg_%'
        OR v_base IN (
          'postgres', 'context', 'lifecontext_app', 'lifecontext_mcp',
          'lifecontext_user', 'lifecontext_vault', 'public'
        ) THEN
    v_base := 'u_' || v_base;
  END IF;

  v_base := left(v_base, 63);

  -- 6. Deterministically allocate a non-colliding username across context.users AND context.circles
  v_username := NULL;
  v_candidate := v_base;
  PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(v_candidate, 7101));
  IF NOT EXISTS (SELECT 1 FROM context.users u WHERE u.username = v_candidate)
     AND NOT EXISTS (SELECT 1 FROM context.circles c WHERE c.name = v_candidate) THEN
    v_username := v_candidate;
  ELSE
    -- 'space' and 'pg' are valid bare slugs, but appending '_2' would produce forbidden
    -- 'space_*' / 'pg_*' prefixes; rewrite to 'u_space' / 'u_pg' before allocating a fallback.
    IF v_base IN ('space', 'pg') THEN
      v_base := 'u_' || v_base;
      v_candidate := v_base;
      PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(v_candidate, 7101));
      IF NOT EXISTS (SELECT 1 FROM context.users u WHERE u.username = v_candidate)
         AND NOT EXISTS (SELECT 1 FROM context.circles c WHERE c.name = v_candidate) THEN
        v_username := v_candidate;
      END IF;
    END IF;
    IF v_username IS NULL THEN
      FOR v_suffix IN 2..10000 LOOP
        v_suffix_str := '_' || v_suffix::text;
        v_candidate := left(v_base, 63 - char_length(v_suffix_str)) || v_suffix_str;
        PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(v_candidate, 7101));
        IF NOT EXISTS (SELECT 1 FROM context.users u WHERE u.username = v_candidate)
           AND NOT EXISTS (SELECT 1 FROM context.circles c WHERE c.name = v_candidate) THEN
          v_username := v_candidate;
          EXIT;
        END IF;
      END LOOP;
    END IF;
  END IF;

  IF v_username IS NULL THEN
    RAISE EXCEPTION 'Unable to allocate unique username for preferred slug %', v_base
      USING ERRCODE = '53000';
  END IF;

  -- 7. Insert user (ALWAYS is_admin = FALSE, enabled = TRUE), bind identity, join starter circles
  --    with clean local audit context restored unconditionally on exit or error.
  v_prev_user_id := pg_catalog.current_setting('lifecontext.user_id', true);
  v_prev_actor   := pg_catalog.current_setting('lifecontext.actor', true);
  v_prev_reason  := pg_catalog.current_setting('lifecontext.reason', true);

  PERFORM pg_catalog.set_config('lifecontext.user_id', '', true);
  PERFORM pg_catalog.set_config('lifecontext.actor', 'oidc_auto_provision', true);
  PERFORM pg_catalog.set_config('lifecontext.reason', 'auto-provisioned via ' || v_issuer, true);

  BEGIN
    INSERT INTO context.users (username, display_name, can_access_vault, is_admin, enabled)
    VALUES (v_username, v_display_name, v_can_vault, FALSE, TRUE)
    RETURNING id INTO v_user_id;

    INSERT INTO mcp.user_identities (issuer, subject, user_id, email, last_login_at)
    VALUES (v_issuer, v_subject, v_user_id, v_email, now());

    -- Non-secret audit row for identity binding (NEVER logs email)
    INSERT INTO context.audit_log (
      table_name, action, item_id, item_version, space,
      changed_by, actor_app, change_reason, changed_fields, old_data, new_data
    )
    VALUES (
      'mcp.user_identities', 'INSERT', NULL, NULL, v_username,
      'oidc_auto_provision', 'oidc_auto_provision', 'auto-provisioned via ' || v_issuer,
      ARRAY['issuer', 'subject'],
      NULL,
      jsonb_build_object('user_id', v_user_id, 'issuer', v_issuer, 'subject', v_subject)
    );

    -- Join active starter circles in canonical ORDER BY c ASC (matching mcp.redeem_invite)
    FOR v_circle IN
      SELECT DISTINCT lower(btrim(c))
      FROM unnest(COALESCE(p_starter_circles, '{}'::TEXT[])) AS c
      WHERE btrim(c) <> ''
      ORDER BY 1 ASC
    LOOP
      SELECT c.archived_at INTO v_circle_archived
      FROM context.circles c
      WHERE c.name = v_circle
      FOR SHARE;

      IF FOUND AND v_circle_archived IS NULL THEN
        INSERT INTO context.circle_members (circle, user_id, role, invited_by)
        VALUES (v_circle, v_user_id, 'write', 'oidc_auto_provision')
        ON CONFLICT ON CONSTRAINT circle_members_pkey DO NOTHING;
      END IF;
    END LOOP;
  EXCEPTION WHEN OTHERS THEN
    PERFORM pg_catalog.set_config('lifecontext.user_id', COALESCE(v_prev_user_id, ''), true);
    PERFORM pg_catalog.set_config('lifecontext.actor', COALESCE(v_prev_actor, ''), true);
    PERFORM pg_catalog.set_config('lifecontext.reason', COALESCE(v_prev_reason, ''), true);
    RAISE;
  END;

  PERFORM pg_catalog.set_config('lifecontext.user_id', COALESCE(v_prev_user_id, ''), true);
  PERFORM pg_catalog.set_config('lifecontext.actor', COALESCE(v_prev_actor, ''), true);
  PERFORM pg_catalog.set_config('lifecontext.reason', COALESCE(v_prev_reason, ''), true);

  RETURN QUERY
  SELECT
    v_user_id,
    v_username,
    v_display_name,
    v_can_vault,
    FALSE,
    TRUE,
    TRUE;
END;
$$;

REVOKE ALL ON FUNCTION
  context.admin_list_users(),
  context.admin_create_user(TEXT, TEXT, BOOLEAN, BOOLEAN),
  context.admin_update_user(UUID, TEXT, BOOLEAN, BOOLEAN, BOOLEAN, TEXT),
  context.revoke_user_sessions(UUID),
  context.admin_create_invite(BYTEA, UUID, TEXT[], INTEGER),
  context.admin_revoke_invite(UUID),
  context.admin_unlink_identity(UUID, TEXT, TEXT),
  mcp.bind_legacy_issuer(TEXT),
  mcp.touch_identity_login(TEXT, TEXT, TEXT),
  mcp.redeem_invite(BYTEA, TEXT, TEXT, TEXT),
  mcp.provision_oidc_user(TEXT, TEXT, TEXT, TEXT, TEXT, BOOLEAN, TEXT[])
FROM PUBLIC;

-- ============================================================================
-- 7. Static Role Object Grants Helper (`context.grant_static_roles()`)
-- ============================================================================

CREATE OR REPLACE FUNCTION context.grant_static_roles()
RETURNS VOID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, context, vault, mcp, ingest AS $$
BEGIN
  -- 1. Runtime proxy role: lifecontext_mcp (ZERO USAGE on context and vault!)
  IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'lifecontext_mcp') THEN
    REVOKE ALL ON SCHEMA context, vault FROM lifecontext_mcp;

    GRANT USAGE ON SCHEMA mcp, ingest TO lifecontext_mcp;

    REVOKE ALL ON TABLE mcp.users_ro, mcp.user_identities, mcp.user_invites FROM lifecontext_mcp;
    GRANT SELECT ON mcp.users_ro, mcp.user_identities, mcp.user_invites TO lifecontext_mcp;

    GRANT SELECT, INSERT, UPDATE, DELETE ON mcp.refresh_tokens, mcp.oauth_clients TO lifecontext_mcp;
    GRANT SELECT, INSERT, UPDATE, DELETE ON ingest.sources, ingest.imap_cursors TO lifecontext_mcp;

    REVOKE ALL ON TABLE ingest.audit_log FROM lifecontext_mcp;
    GRANT SELECT, INSERT ON ingest.audit_log TO lifecontext_mcp;

    REVOKE ALL ON TABLE ingest.email_triage FROM lifecontext_mcp;
    GRANT SELECT, INSERT, DELETE ON ingest.email_triage TO lifecontext_mcp;

    GRANT EXECUTE ON FUNCTION
      mcp.bind_legacy_issuer(TEXT),
      mcp.touch_identity_login(TEXT, TEXT, TEXT),
      mcp.redeem_invite(BYTEA, TEXT, TEXT, TEXT),
      mcp.provision_oidc_user(TEXT, TEXT, TEXT, TEXT, TEXT, BOOLEAN, TEXT[])
    TO lifecontext_mcp;
  END IF;

  -- 2. Base user capability role: lifecontext_user (ZERO USAGE on vault, mcp, ingest; ZERO grants on context.users)
  IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'lifecontext_user') THEN
    REVOKE ALL ON SCHEMA vault, mcp, ingest FROM lifecontext_user;
    REVOKE ALL ON TABLE context.users FROM lifecontext_user;

    GRANT USAGE ON SCHEMA context TO lifecontext_user;

    REVOKE ALL ON TABLE context.items, context.circles, context.audit_log, context.user_directory FROM lifecontext_user;
    GRANT SELECT, INSERT, UPDATE ON context.items, context.circles TO lifecontext_user;
    GRANT SELECT, INSERT, UPDATE, DELETE ON
      context.circle_members,
      context.item_members,
      context.item_circles,
      context.item_links
    TO lifecontext_user;
    GRANT SELECT ON
      context.audit_log,
      context.active_items,
      context.catalog,
      context.expiring_soon,
      context.recent_changes,
      context.item_versions,
      context.user_directory
    TO lifecontext_user;

    GRANT EXECUTE ON FUNCTION
      context.acting_user_id(),
      context.acting_user(),
      context.acting_role(),
      context.my_can_access_vault(),
      context.my_is_admin(),
      context.my_is_enabled(),
      context.user_exists(TEXT),
      context.resolve_user_id(TEXT),
      context.whoami(),
      context.my_circles(),
      context.search(TEXT, TEXT, TEXT[], BOOLEAN, INTEGER),
      context.role_rank(TEXT),
      context.my_circle_access(TEXT),
      context.my_circle_access_any(TEXT),
      context.my_circle_role(TEXT),
      context.my_circle_member_exists(TEXT),
      context.my_item_access(UUID),
      context.my_item_access_name(UUID),
      context.my_item_from_version(UUID),
      context.my_secret_from_version(UUID),
      context.my_item_added_at(UUID),
      context.item_current_space(UUID),
      context.revoke_user_sessions(UUID),
      context.admin_list_users(),
      context.admin_create_user(TEXT, TEXT, BOOLEAN, BOOLEAN),
      context.admin_update_user(UUID, TEXT, BOOLEAN, BOOLEAN, BOOLEAN, TEXT),
      context.admin_create_invite(BYTEA, UUID, TEXT[], INTEGER),
      context.admin_revoke_invite(UUID),
      context.admin_unlink_identity(UUID, TEXT, TEXT)
    TO lifecontext_user;
  END IF;

  -- 3. Vault capability role: lifecontext_vault (inherits lifecontext_user + vault.*)
  IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'lifecontext_vault') THEN
    REVOKE ALL ON SCHEMA mcp, ingest FROM lifecontext_vault;
    REVOKE ALL ON TABLE context.users FROM lifecontext_vault;

    GRANT USAGE ON SCHEMA vault TO lifecontext_vault;

    REVOKE ALL ON TABLE vault.secrets, vault.files, vault.secret_versions FROM lifecontext_vault;
    GRANT SELECT, INSERT, UPDATE ON vault.secrets, vault.files TO lifecontext_vault;
    GRANT SELECT ON vault.active_files, vault.secret_versions TO lifecontext_vault;
    GRANT EXECUTE ON FUNCTION vault.log_secret_read(UUID, INTEGER, TEXT, TEXT[]) TO lifecontext_vault;
  END IF;
END;
$$;

REVOKE ALL ON FUNCTION context.grant_static_roles() FROM PUBLIC;

-- Apply grants automatically when static roles were created before running migrations
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'lifecontext_mcp')
     AND EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'lifecontext_user')
     AND EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'lifecontext_vault') THEN
    PERFORM context.grant_static_roles();
  END IF;
END $$;

-- Revoke legacy per-user PostgreSQL role grants on application schemas/objects so old
-- login roles from Migrations 01..11 cannot bypass GUC-based RLS via `SET lifecontext.user_id`.
DO $$
DECLARE
  v_role TEXT;
BEGIN
  FOR v_role IN
    SELECT r.rolname
    FROM pg_catalog.pg_roles r
    WHERE NOT r.rolsuper
      AND r.rolname NOT LIKE 'pg_%'
      AND r.rolname NOT IN (
        'postgres', 'context', 'lifecontext_mcp',
        'lifecontext_user', 'lifecontext_vault', 'public'
      )
      AND (
        pg_catalog.has_schema_privilege(r.oid, 'context', 'USAGE')
        OR pg_catalog.has_schema_privilege(r.oid, 'context', 'CREATE')
        OR pg_catalog.has_schema_privilege(r.oid, 'vault', 'USAGE')
        OR pg_catalog.has_schema_privilege(r.oid, 'vault', 'CREATE')
        OR pg_catalog.has_schema_privilege(r.oid, 'mcp', 'USAGE')
        OR pg_catalog.has_schema_privilege(r.oid, 'mcp', 'CREATE')
        OR pg_catalog.has_schema_privilege(r.oid, 'ingest', 'USAGE')
        OR pg_catalog.has_schema_privilege(r.oid, 'ingest', 'CREATE')
      )
    ORDER BY r.rolname
  LOOP
    EXECUTE format('REVOKE ALL ON ALL TABLES IN SCHEMA context, vault, mcp, ingest FROM %I', v_role);
    EXECUTE format('REVOKE ALL ON ALL SEQUENCES IN SCHEMA context, vault, mcp, ingest FROM %I', v_role);
    EXECUTE format('REVOKE ALL ON ALL FUNCTIONS IN SCHEMA context, vault, mcp, ingest FROM %I', v_role);
    EXECUTE format('REVOKE ALL ON SCHEMA context, vault, mcp, ingest FROM %I', v_role);
  END LOOP;
END $$;

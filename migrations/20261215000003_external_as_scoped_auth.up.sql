-- External-AS OAuth RS, Scoped RLS, Durable Console Sessions & Zero Runtime Admin
-- (PostgreSQL 18, Migration 15).
--
-- Removes built-in OAuth broker tables (`mcp.refresh_tokens`, `mcp.oauth_clients`),
-- runtime admin privileges (`context.users.is_admin`, `context.admin_*` RPCs), and
-- per-user vault booleans (`context.users.can_access_vault`, `context.my_can_access_vault()`)
-- in favor of:
--   - External-AS scope-gated `AS RESTRICTIVE` RLS policies across all 10 RLS tables
--   - SQL scope helpers (`context.acting_scopes()`, `context.has_scope(TEXT)`) enforcing the
--     write-requires-read lattice
--   - Cross-schema scoped bridges (`context.item_has_secret(UUID)`,
--     `context.vault_parent_item_meta(UUID, BOOLEAN)`)
--   - Durable Console BFF sessions & auth tables (`mcp.web_sessions`, `mcp.auth_transactions`,
--     `mcp.logout_token_jtis`, `mcp.auth_audit_log`)
--   - Verified-email protection & identity linking/unlinking RPCs (`mcp.provision_oidc_user`,
--     `mcp.redeem_invite`, `mcp.link_oidc_identity`, `mcp.unlink_oidc_identity`,
--     `mcp.touch_identity_login`, `mcp.advance_identity_tokens_valid_after`)
--   - Self-service session revocation (`context.revoke_my_sessions()`)
--   - Strict 2-way schema firewall in `context.grant_static_roles()`

-- ============================================================================
-- 1. New Tables in Schema `mcp` (Owned by `context`, REVOKE ALL FROM PUBLIC)
-- ============================================================================

CREATE TABLE mcp.web_sessions (
  id                     UUID        PRIMARY KEY DEFAULT uuidv7(),
  token_hash             BYTEA       NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
  user_id                UUID        NOT NULL REFERENCES context.users(id) ON DELETE CASCADE,
  identity_issuer        TEXT        NOT NULL CHECK (btrim(identity_issuer) <> ''),
  identity_subject       TEXT        NOT NULL CHECK (btrim(identity_subject) <> ''),
  upstream_sid           TEXT,
  csrf_secret            BYTEA       NOT NULL CHECK (octet_length(csrf_secret) = 32),
  authenticated_at       TIMESTAMPTZ NOT NULL,
  eligibility_checked_at TIMESTAMPTZ NOT NULL,
  last_seen_at           TIMESTAMPTZ NOT NULL,
  idle_expires_at        TIMESTAMPTZ NOT NULL,
  absolute_expires_at    TIMESTAMPTZ NOT NULL,
  revoked_at             TIMESTAMPTZ,
  user_agent             TEXT        NOT NULL DEFAULT '' CHECK (char_length(user_agent) <= 256),
  created_at             TIMESTAMPTZ NOT NULL DEFAULT now(),
  CHECK (idle_expires_at <= absolute_expires_at)
);

COMMENT ON TABLE mcp.web_sessions IS
  'Durable sliding Console BFF sessions keyed by SHA-256 hashed opaque session tokens. Accessed solely by lifecontext_mcp.';

CREATE INDEX idx_mcp_web_sessions_user_active
  ON mcp.web_sessions (user_id, last_seen_at DESC)
  WHERE revoked_at IS NULL;

CREATE INDEX idx_mcp_web_sessions_upstream_sid
  ON mcp.web_sessions (identity_issuer, upstream_sid)
  WHERE upstream_sid IS NOT NULL AND revoked_at IS NULL;

CREATE INDEX idx_mcp_web_sessions_identity
  ON mcp.web_sessions (identity_issuer, identity_subject)
  WHERE revoked_at IS NULL;

CREATE INDEX idx_mcp_web_sessions_expires
  ON mcp.web_sessions (absolute_expires_at);

REVOKE ALL ON TABLE mcp.web_sessions FROM PUBLIC;

CREATE TABLE mcp.auth_transactions (
  id                 UUID        PRIMARY KEY DEFAULT uuidv7(),
  tx_hash            BYTEA       NOT NULL UNIQUE CHECK (octet_length(tx_hash) = 32),
  purpose            TEXT        NOT NULL CHECK (purpose IN ('login', 'invite', 'link', 'reauth')),
  provider_id        TEXT        NOT NULL CHECK (btrim(provider_id) <> ''),
  state_hash         BYTEA       NOT NULL UNIQUE CHECK (octet_length(state_hash) = 32),
  nonce              TEXT        NOT NULL CHECK (btrim(nonce) <> ''),
  pkce_verifier      TEXT        NOT NULL CHECK (btrim(pkce_verifier) <> ''),
  return_to          TEXT        NOT NULL DEFAULT '/',
  invite_token_hash  BYTEA       CHECK (invite_token_hash IS NULL OR octet_length(invite_token_hash) = 32),
  link_user_id       UUID        REFERENCES context.users(id) ON DELETE CASCADE,
  require_fresh_auth BOOLEAN     NOT NULL DEFAULT FALSE,
  created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at         TIMESTAMPTZ NOT NULL,
  consumed_at        TIMESTAMPTZ
);

COMMENT ON TABLE mcp.auth_transactions IS
  'Durable single-use OIDC PKCE / invite / identity-link / fresh-reauth transactions bound to browser cookies. Accessed solely by lifecontext_mcp.';

CREATE INDEX idx_mcp_auth_transactions_expires
  ON mcp.auth_transactions (expires_at);

REVOKE ALL ON TABLE mcp.auth_transactions FROM PUBLIC;

CREATE TABLE mcp.logout_token_jtis (
  issuer     TEXT        NOT NULL CHECK (btrim(issuer) <> ''),
  jti        TEXT        NOT NULL CHECK (btrim(jti) <> ''),
  expires_at TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (issuer, jti)
);

COMMENT ON TABLE mcp.logout_token_jtis IS
  'Replay-defense cache for OIDC Back-Channel Logout token JTIs. Accessed solely by lifecontext_mcp.';

CREATE INDEX idx_mcp_logout_token_jtis_expires
  ON mcp.logout_token_jtis (expires_at);

REVOKE ALL ON TABLE mcp.logout_token_jtis FROM PUBLIC;

CREATE TABLE mcp.auth_audit_log (
  id          BIGSERIAL   PRIMARY KEY,
  occurred_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  user_id     UUID        REFERENCES context.users(id) ON DELETE SET NULL,
  action      TEXT        NOT NULL CHECK (btrim(action) <> '' AND char_length(action) <= 64),
  actor       TEXT        NOT NULL CHECK (btrim(actor) <> '' AND char_length(actor) <= 128),
  provider_id TEXT        CHECK (provider_id IS NULL OR char_length(provider_id) <= 64),
  session_id  UUID,
  details     JSONB       NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(details) = 'object')
);

COMMENT ON TABLE mcp.auth_audit_log IS
  'Append-only always-on security lifecycle audit log (independent of [sources].enabled). lifecontext_mcp holds SELECT and INSERT only.';

CREATE INDEX idx_mcp_auth_audit_log_user_time
  ON mcp.auth_audit_log (user_id, occurred_at DESC, id DESC);

REVOKE ALL ON TABLE mcp.auth_audit_log FROM PUBLIC;
REVOKE ALL ON SEQUENCE mcp.auth_audit_log_id_seq FROM PUBLIC;

-- ============================================================================
-- 2. Alter `mcp.user_identities`, `mcp.user_invites` & `context.users` (ADD)
-- ============================================================================

ALTER TABLE mcp.user_identities
  ADD COLUMN email_verified BOOLEAN NOT NULL DEFAULT FALSE,
  ADD COLUMN tokens_valid_after TIMESTAMPTZ;

CREATE INDEX idx_mcp_user_identities_verified_email
  ON mcp.user_identities (lower(btrim(email)))
  WHERE email_verified AND email <> '';

ALTER TABLE mcp.user_invites
  ADD COLUMN allowed_issuer TEXT,
  ADD COLUMN expected_email TEXT;

ALTER TABLE context.users
  ADD COLUMN merged_into_user_id UUID REFERENCES context.users(id) ON DELETE RESTRICT,
  ADD CONSTRAINT chk_context_users_no_self_merge
    CHECK (merged_into_user_id IS NULL OR merged_into_user_id <> id);

-- ============================================================================
-- 3. Scope Helpers, Scoped Bridges, Updated Views, Triggers & Auth RPCs
-- ============================================================================

-- 3.1 Parse comma-separated `lifecontext.scopes` GUC into canonical trimmed TEXT[].
CREATE OR REPLACE FUNCTION context.acting_scopes()
RETURNS TEXT[]
LANGUAGE sql STABLE
SET search_path = pg_catalog AS $$
  SELECT CASE
    WHEN NULLIF(btrim(COALESCE(pg_catalog.current_setting('lifecontext.scopes', true), '')), '') IS NULL
      THEN '{}'::TEXT[]
    ELSE COALESCE(
      ARRAY(
        SELECT btrim(s)
        FROM unnest(
          string_to_array(
            pg_catalog.current_setting('lifecontext.scopes', true),
            ','
          )
        ) AS s
        WHERE btrim(s) <> ''
      ),
      '{}'::TEXT[]
    )
  END;
$$;

-- 3.2 Canonical scope predicate enforcing write-requires-read lattice in SQL.
CREATE OR REPLACE FUNCTION context.has_scope(p_required TEXT)
RETURNS BOOLEAN
LANGUAGE plpgsql STABLE
SET search_path = pg_catalog, context AS $$
DECLARE
  v_scopes TEXT[];
BEGIN
  IF p_required IS NULL
     OR p_required NOT IN (
       'context:read', 'context:write', 'sharing:write',
       'vault:read', 'vault:write',
       'sources:read', 'sources:write',
       'console:full'
     ) THEN
    RETURN FALSE;
  END IF;

  v_scopes := context.acting_scopes();
  IF cardinality(v_scopes) = 0 THEN
    RETURN FALSE;
  END IF;

  IF 'console:full' = ANY(v_scopes) THEN
    RETURN TRUE;
  END IF;

  RETURN CASE p_required
    WHEN 'context:write' THEN
      'context:write' = ANY(v_scopes) AND 'context:read' = ANY(v_scopes)
    WHEN 'sharing:write' THEN
      'sharing:write' = ANY(v_scopes) AND 'context:read' = ANY(v_scopes)
    WHEN 'vault:write' THEN
      'vault:write' = ANY(v_scopes) AND 'vault:read' = ANY(v_scopes)
    WHEN 'sources:write' THEN
      'sources:write' = ANY(v_scopes) AND 'sources:read' = ANY(v_scopes)
    WHEN 'context:read' THEN
      'context:read' = ANY(v_scopes)
    WHEN 'vault:read' THEN
      'vault:read' = ANY(v_scopes)
    WHEN 'sources:read' THEN
      'sources:read' = ANY(v_scopes)
    WHEN 'console:full' THEN
      FALSE
    ELSE FALSE
  END;
END;
$$;

-- 3.3 Scoped boolean bridge: lets context:read callers check whether an accessible item has a secret
--     without needing USAGE on schema `vault` or `vault:read` scope.
CREATE OR REPLACE FUNCTION context.item_has_secret(p_item_id UUID)
RETURNS BOOLEAN
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, context, vault AS $$
DECLARE
  v_uid UUID := context._acting_enabled_user_id();
BEGIN
  IF p_item_id IS NULL
     OR v_uid IS NULL
     OR NOT context.has_scope('context:read')
     OR context._item_access_for_user(p_item_id, v_uid) < 1 THEN
    RETURN FALSE;
  END IF;

  RETURN EXISTS (
    SELECT 1
    FROM vault.secrets s
    WHERE s.item_id = p_item_id
  );
END;
$$;

-- 3.4 Scoped metadata bridge for `lifecontext_vault` ONLY: lets vault-only tokens inspect minimal
--     parent item metadata (id, space, archived_at, access_level) without exposing title/body/tags/links.
CREATE OR REPLACE FUNCTION context.vault_parent_item_meta(
  p_item_id       UUID,
  p_require_write BOOLEAN DEFAULT FALSE
)
RETURNS TABLE (
  id           UUID,
  space        TEXT,
  archived_at  TIMESTAMPTZ,
  access_level SMALLINT
)
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, context AS $$
DECLARE
  v_pg_role TEXT := COALESCE(NULLIF(NULLIF(pg_catalog.current_setting('role', true), 'none'), ''), session_user);
  v_uid     UUID := context._acting_enabled_user_id();
  v_req_sc  TEXT := CASE WHEN COALESCE(p_require_write, FALSE) THEN 'vault:write' ELSE 'vault:read' END;
  v_min_lvl SMALLINT := CASE WHEN COALESCE(p_require_write, FALSE) THEN 2 ELSE 1 END;
  v_lvl     SMALLINT;
BEGIN
  IF p_item_id IS NULL
     OR v_uid IS NULL
     OR NOT pg_catalog.has_schema_privilege(v_pg_role, 'vault', 'USAGE')
     OR NOT context.has_scope(v_req_sc) THEN
    RETURN;
  END IF;

  v_lvl := context._item_access_for_user(p_item_id, v_uid);
  IF v_lvl < v_min_lvl THEN
    RETURN;
  END IF;

  RETURN QUERY
  SELECT i.id, i.space, i.archived_at, v_lvl
  FROM context.items i
  WHERE i.id = p_item_id;
END;
$$;

-- 3.5 Self-service global session revocation (Console fresh-auth flow).
CREATE OR REPLACE FUNCTION context.revoke_my_sessions()
RETURNS TIMESTAMPTZ
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, context, mcp AS $$
DECLARE
  v_uid        UUID := context._acting_enabled_user_id();
  v_old_cutoff TIMESTAMPTZ;
  v_cutoff     TIMESTAMPTZ;
  v_next_sec   TIMESTAMPTZ;
BEGIN
  IF v_uid IS NULL OR NOT context.has_scope('console:full') THEN
    RAISE EXCEPTION 'permission denied: console:full scope and active user required to revoke sessions'
      USING ERRCODE = '42501';
  END IF;

  SELECT u.tokens_valid_after INTO v_old_cutoff
  FROM context.users u
  WHERE u.id = v_uid
  FOR UPDATE;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'permission denied: user account % is not active', v_uid
      USING ERRCODE = '42501', DETAIL = 'user_disabled';
  END IF;

  v_next_sec := date_trunc('second', now()) + interval '1 second';
  IF v_old_cutoff IS NOT NULL AND v_old_cutoff >= v_next_sec THEN
    v_cutoff := date_trunc('second', v_old_cutoff) + interval '1 second';
  ELSE
    v_cutoff := GREATEST(COALESCE(v_old_cutoff, to_timestamp(0)), v_next_sec);
  END IF;

  UPDATE context.users
  SET tokens_valid_after = v_cutoff
  WHERE id = v_uid;

  UPDATE mcp.web_sessions
  SET revoked_at = now()
  WHERE user_id = v_uid
    AND revoked_at IS NULL;

  RETURN v_cutoff;
END;
$$;

-- 3.6 Gate `context.item_current_space` on `context:read` so vault-only tokens cannot probe item spaces.
CREATE OR REPLACE FUNCTION context.item_current_space(p_item_id UUID)
RETURNS TEXT
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, context AS $$
  SELECT CASE
    WHEN context.has_scope('context:read')
         AND context._item_access_for_user(p_item_id, context._acting_enabled_user_id()) >= 1
      THEN (SELECT i.space FROM context.items i WHERE i.id = p_item_id)
    ELSE NULL
  END;
$$;

-- 3.7 Recreate `context.whoami()` returning `(user_id, username, allowed_spaces, active_scopes)`.
DROP FUNCTION IF EXISTS context.whoami();
CREATE FUNCTION context.whoami()
RETURNS TABLE (
  user_id        UUID,
  username       TEXT,
  allowed_spaces TEXT[],
  active_scopes  TEXT[]
)
LANGUAGE sql STABLE SECURITY INVOKER
SET search_path = pg_catalog, context AS $$
  SELECT
    CASE WHEN x.u_name IS NULL THEN NULL::UUID ELSE x.u_id END,
    x.u_name,
    CASE
      WHEN x.u_name IS NULL OR NOT context.has_scope('context:read') THEN '{}'::TEXT[]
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
    CASE
      WHEN x.u_name IS NULL THEN '{}'::TEXT[]
      ELSE context.acting_scopes()
    END
  FROM (
    SELECT
      context.acting_user_id() AS u_id,
      context.acting_user()    AS u_name
  ) x;
$$;

-- 3.8 Update `context.user_directory` view to require `context:read`.
CREATE OR REPLACE VIEW context.user_directory
WITH (security_invoker = false) AS
SELECT
  id,
  username,
  display_name,
  enabled
FROM context.users
WHERE context.acting_user_id() IS NOT NULL
  AND context.my_is_enabled()
  AND context.has_scope('context:read');

COMMENT ON VIEW context.user_directory IS
  'Fail-closed non-privileged user directory view exposing only (id, username, display_name, enabled) to active authenticated app users holding context:read scope.';

REVOKE ALL ON TABLE context.user_directory FROM PUBLIC;

-- 3.9 Update `context.trg_users_before_write()` and `context.trg_audit_users()`
--     to drop `can_access_vault` and `is_admin` references and track `merged_into_user_id`.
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
       OR NEW.enabled IS DISTINCT FROM OLD.enabled
       OR NEW.tokens_valid_after IS DISTINCT FROM OLD.tokens_valid_after
       OR NEW.merged_into_user_id IS DISTINCT FROM OLD.merged_into_user_id THEN
      NEW.updated_at := now();
    ELSE
      NEW.updated_at := OLD.updated_at;
    END IF;
  END IF;

  RETURN NEW;
END;
$$;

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
    'user_id',             NEW.id,
    'username',            NEW.username,
    'display_name',        NEW.display_name,
    'enabled',             NEW.enabled,
    'tokens_valid_after',  NEW.tokens_valid_after,
    'merged_into_user_id', NEW.merged_into_user_id
  );

  IF TG_OP = 'INSERT' THEN
    v_changed := ARRAY(SELECT k FROM jsonb_object_keys(v_new) AS k ORDER BY k);
  ELSE
    v_old_raw := jsonb_build_object(
      'user_id',             OLD.id,
      'username',            OLD.username,
      'display_name',        OLD.display_name,
      'enabled',             OLD.enabled,
      'tokens_valid_after',  OLD.tokens_valid_after,
      'merged_into_user_id', OLD.merged_into_user_id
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

-- 3.10 Update `context.trg_guard_vault_space_move()` and `vault.log_secret_read(...)`
--      to replace `my_can_access_vault()` with scope + enabled checks.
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
       OR NOT context.my_is_enabled()
       OR NOT context.has_scope('vault:write')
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
     OR NOT context.my_is_enabled()
     OR NOT context.has_scope('vault:read')
     OR context._item_access_for_user(p_item_id, v_caller_id) < 1 THEN
    RAISE EXCEPTION 'permission denied for vault secret read audit'
      USING ERRCODE = '42501';
  END IF;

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

-- 3.11 Recreate `mcp.users_ro` without `is_admin` / `can_access_vault`.
DROP VIEW IF EXISTS mcp.users_ro;
CREATE VIEW mcp.users_ro
WITH (security_invoker = false) AS
SELECT
  id AS user_id,
  username,
  display_name,
  enabled,
  tokens_valid_after,
  merged_into_user_id,
  created_at,
  updated_at
FROM context.users;

COMMENT ON VIEW mcp.users_ro IS
  'Read-only view owned by context (security_invoker = false) exposing user_id and auth metadata to lifecontext_mcp with ZERO USAGE on schema context.';

REVOKE ALL ON TABLE mcp.users_ro FROM PUBLIC;

-- 3.12 Update `mcp.touch_identity_login(TEXT, TEXT)` (drop legacy 3-arg overload)
--      and add `mcp.advance_identity_tokens_valid_after(TEXT, TEXT)` for Back-Channel Logout.
DROP FUNCTION IF EXISTS mcp.touch_identity_login(TEXT, TEXT, TEXT);
CREATE FUNCTION mcp.touch_identity_login(
  p_issuer  TEXT,
  p_subject TEXT
)
RETURNS VOID
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, context, mcp AS $$
DECLARE
  v_issuer  TEXT := btrim(COALESCE(p_issuer, ''));
  v_subject TEXT := btrim(COALESCE(p_subject, ''));
BEGIN
  IF v_issuer = '' OR v_subject = '' THEN
    RETURN;
  END IF;

  UPDATE mcp.user_identities
  SET last_login_at = now()
  WHERE issuer = v_issuer
    AND subject = v_subject;
END;
$$;

CREATE OR REPLACE FUNCTION mcp.advance_identity_tokens_valid_after(
  p_issuer  TEXT,
  p_subject TEXT
)
RETURNS TIMESTAMPTZ
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, context, mcp AS $$
DECLARE
  v_issuer   TEXT := btrim(COALESCE(p_issuer, ''));
  v_subject  TEXT := btrim(COALESCE(p_subject, ''));
  v_next_sec TIMESTAMPTZ;
  v_cutoff   TIMESTAMPTZ;
BEGIN
  IF v_issuer = '' OR v_subject = '' THEN
    RETURN NULL;
  END IF;

  v_next_sec := date_trunc('second', now()) + interval '1 second';

  UPDATE mcp.user_identities
  SET tokens_valid_after = CASE
    WHEN tokens_valid_after IS NOT NULL AND tokens_valid_after >= v_next_sec
      THEN date_trunc('second', tokens_valid_after) + interval '1 second'
    ELSE GREATEST(COALESCE(tokens_valid_after, to_timestamp(0)), v_next_sec)
  END
  WHERE issuer = v_issuer
    AND subject = v_subject
  RETURNING tokens_valid_after INTO v_cutoff;

  RETURN v_cutoff;
END;
$$;

-- 3.13 Recreate `mcp.provision_oidc_user(...)` with verified-email guard and no vault/admin columns.
DROP FUNCTION IF EXISTS mcp.provision_oidc_user(TEXT, TEXT, TEXT, TEXT, TEXT, BOOLEAN, TEXT[]);
CREATE FUNCTION mcp.provision_oidc_user(
  p_issuer             TEXT,
  p_subject            TEXT,
  p_preferred_username TEXT,
  p_display_name       TEXT,
  p_email              TEXT,
  p_email_verified     BOOLEAN DEFAULT FALSE,
  p_starter_circles    TEXT[]  DEFAULT '{}'
)
RETURNS TABLE (
  user_id      UUID,
  username     TEXT,
  display_name TEXT,
  enabled      BOOLEAN,
  created      BOOLEAN
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, context, mcp, public AS $$
DECLARE
  v_issuer          TEXT := btrim(COALESCE(p_issuer, ''));
  v_subject         TEXT := btrim(COALESCE(p_subject, ''));
  v_display_name    TEXT := btrim(COALESCE(p_display_name, ''));
  v_email           TEXT := btrim(COALESCE(p_email, ''));
  v_email_verified  BOOLEAN;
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

  v_email_verified := COALESCE(p_email_verified, FALSE) AND v_email <> '';

  -- 2. Serialize concurrent logins/provisioning for the same (issuer, subject).
  --    Strict lock partial order: 7105 (per-identity) -> 7104 (slug alloc) -> 7101 (per-name).
  PERFORM pg_catalog.pg_advisory_xact_lock(
    pg_catalog.hashtextextended(v_issuer || chr(31) || v_subject, 7105)
  );

  -- 3. Fast path: check if (issuer, subject) is already bound
  SELECT u.id, u.username, u.display_name, u.enabled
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

    IF v_email_verified AND NOT EXISTS (
      SELECT 1
      FROM mcp.user_identities ui
      WHERE ui.email_verified
        AND ui.email <> ''
        AND lower(btrim(ui.email)) = lower(v_email)
        AND ui.user_id <> v_existing.id
    ) THEN
      UPDATE mcp.user_identities
      SET last_login_at  = now(),
          email          = v_email,
          email_verified = TRUE
      WHERE issuer = v_issuer
        AND subject = v_subject;
    ELSE
      UPDATE mcp.user_identities
      SET last_login_at = now()
      WHERE issuer = v_issuer
        AND subject = v_subject;
    END IF;

    RETURN QUERY
    SELECT
      v_existing.id,
      v_existing.username,
      v_existing.display_name,
      v_existing.enabled,
      FALSE;
    RETURN;
  END IF;

  -- 4. Acquire global provisioning lock so concurrent slug allocation and verified-email checks cannot race
  PERFORM pg_catalog.pg_advisory_xact_lock(7104::BIGINT);

  -- Re-check after acquiring 7104 in case mcp.redeem_invite or mcp.link_oidc_identity bound this identity
  SELECT u.id, u.username, u.display_name, u.enabled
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

    IF v_email_verified AND NOT EXISTS (
      SELECT 1
      FROM mcp.user_identities ui
      WHERE ui.email_verified
        AND ui.email <> ''
        AND lower(btrim(ui.email)) = lower(v_email)
        AND ui.user_id <> v_existing.id
    ) THEN
      UPDATE mcp.user_identities
      SET last_login_at  = now(),
          email          = v_email,
          email_verified = TRUE
      WHERE issuer = v_issuer
        AND subject = v_subject;
    ELSE
      UPDATE mcp.user_identities
      SET last_login_at = now()
      WHERE issuer = v_issuer
        AND subject = v_subject;
    END IF;

    RETURN QUERY
    SELECT
      v_existing.id,
      v_existing.username,
      v_existing.display_name,
      v_existing.enabled,
      FALSE;
    RETURN;
  END IF;

  -- Reject auto-provisioning a duplicate account when another user already holds this verified email
  IF v_email_verified AND EXISTS (
    SELECT 1
    FROM mcp.user_identities ui
    WHERE ui.email_verified
      AND ui.email <> ''
      AND lower(btrim(ui.email)) = lower(v_email)
  ) THEN
    RAISE EXCEPTION 'Verified email already belongs to an existing account'
      USING ERRCODE = '23505', DETAIL = 'verified_email_exists';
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

  -- 7. Insert user, bind identity (storing email ONLY when verified), join starter circles
  v_prev_user_id := pg_catalog.current_setting('lifecontext.user_id', true);
  v_prev_actor   := pg_catalog.current_setting('lifecontext.actor', true);
  v_prev_reason  := pg_catalog.current_setting('lifecontext.reason', true);

  PERFORM pg_catalog.set_config('lifecontext.user_id', '', true);
  PERFORM pg_catalog.set_config('lifecontext.actor', 'oidc_auto_provision', true);
  PERFORM pg_catalog.set_config('lifecontext.reason', 'auto-provisioned via ' || v_issuer, true);

  BEGIN
    INSERT INTO context.users (username, display_name, enabled)
    VALUES (v_username, v_display_name, TRUE)
    RETURNING id INTO v_user_id;

    INSERT INTO mcp.user_identities (issuer, subject, user_id, email, email_verified, last_login_at)
    VALUES (
      v_issuer,
      v_subject,
      v_user_id,
      CASE WHEN v_email_verified THEN v_email ELSE '' END,
      v_email_verified,
      now()
    );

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
    TRUE,
    TRUE;
END;
$$;

-- 3.14 Recreate `mcp.redeem_invite(...)` with `allowed_issuer`, `expected_email` & `email_verified`.
DROP FUNCTION IF EXISTS mcp.redeem_invite(BYTEA, TEXT, TEXT, TEXT);
CREATE FUNCTION mcp.redeem_invite(
  p_token_hash     BYTEA,
  p_issuer         TEXT,
  p_subject        TEXT,
  p_email          TEXT    DEFAULT '',
  p_email_verified BOOLEAN DEFAULT FALSE
)
RETURNS TABLE (
  user_id      UUID,
  username     TEXT,
  display_name TEXT
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, context, mcp AS $$
DECLARE
  v_issuer          TEXT := btrim(COALESCE(p_issuer, ''));
  v_subject         TEXT := btrim(COALESCE(p_subject, ''));
  v_email           TEXT := left(btrim(COALESCE(p_email, '')), 320);
  v_email_verified  BOOLEAN;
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

  v_email_verified := COALESCE(p_email_verified, FALSE) AND v_email <> '';

  -- Read target user_id unlocked first so we lock context.users BEFORE mcp.user_invites.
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

  -- Enforce optional issuer restriction
  IF NULLIF(btrim(COALESCE(v_inv.allowed_issuer, '')), '') IS NOT NULL
     AND btrim(v_inv.allowed_issuer) <> v_issuer THEN
    RAISE EXCEPTION 'Invite is restricted to a different identity provider'
      USING ERRCODE = '42501', DETAIL = 'invite_issuer_mismatch';
  END IF;

  -- Enforce optional verified-email restriction
  IF NULLIF(btrim(COALESCE(v_inv.expected_email, '')), '') IS NOT NULL
     AND (
       NOT v_email_verified
       OR lower(v_email) <> lower(btrim(v_inv.expected_email))
     ) THEN
    RAISE EXCEPTION 'Invite requires a verified email matching the invited address'
      USING ERRCODE = '42501', DETAIL = 'invite_email_mismatch';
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

  INSERT INTO mcp.user_identities (issuer, subject, user_id, email, email_verified, last_login_at)
  VALUES (
    v_issuer,
    v_subject,
    v_user.id,
    CASE WHEN v_email_verified THEN v_email ELSE '' END,
    v_email_verified,
    now()
  )
  ON CONFLICT (issuer, subject) DO UPDATE
    SET email          = CASE
                           WHEN EXCLUDED.email_verified AND EXCLUDED.email <> '' THEN EXCLUDED.email
                           ELSE mcp.user_identities.email
                         END,
        email_verified = CASE
                           WHEN EXCLUDED.email_verified AND EXCLUDED.email <> '' THEN TRUE
                           ELSE mcp.user_identities.email_verified
                         END,
        last_login_at  = now()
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

  RETURN QUERY SELECT v_user.id, v_user.username, v_user.display_name;
END;
$$;

-- 3.15 Self-service multi-provider identity linking & unlinking RPCs.
CREATE OR REPLACE FUNCTION mcp.link_oidc_identity(
  p_user_id        UUID,
  p_issuer         TEXT,
  p_subject        TEXT,
  p_email          TEXT    DEFAULT '',
  p_email_verified BOOLEAN DEFAULT FALSE
)
RETURNS VOID
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, context, mcp AS $$
DECLARE
  v_issuer         TEXT := btrim(COALESCE(p_issuer, ''));
  v_subject        TEXT := btrim(COALESCE(p_subject, ''));
  v_email          TEXT := btrim(COALESCE(p_email, ''));
  v_email_verified BOOLEAN;
  v_app            TEXT := NULLIF(COALESCE(NULLIF(btrim(COALESCE(pg_catalog.current_setting('lifecontext.actor', true), '')), ''), NULLIF(btrim(COALESCE(pg_catalog.current_setting('application_name', true), '')), '')), '');
  v_reason         TEXT := NULLIF(btrim(COALESCE(pg_catalog.current_setting('lifecontext.reason', true), '')), '');
  v_user           context.users%ROWTYPE;
  v_existing_uid   UUID;
  v_inserted       BOOLEAN;
BEGIN
  IF p_user_id IS NULL THEN
    RAISE EXCEPTION 'User account is missing or disabled'
      USING ERRCODE = '42501', DETAIL = 'user_disabled';
  END IF;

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

  IF char_length(v_email) > 320
     OR v_email ~ '[[:cntrl:]]' THEN
    RAISE EXCEPTION 'Invalid email'
      USING ERRCODE = '22023';
  END IF;

  v_email_verified := COALESCE(p_email_verified, FALSE) AND v_email <> '';

  -- Match mcp.provision_oidc_user lock partial order: 7105 -> 7104 -> context.users -> mcp.user_identities
  PERFORM pg_catalog.pg_advisory_xact_lock(
    pg_catalog.hashtextextended(v_issuer || chr(31) || v_subject, 7105)
  );
  PERFORM pg_catalog.pg_advisory_xact_lock(7104::BIGINT);

  SELECT u.* INTO v_user
  FROM context.users u
  WHERE u.id = p_user_id
  FOR UPDATE;

  IF NOT FOUND OR NOT v_user.enabled THEN
    RAISE EXCEPTION 'User account is missing or disabled'
      USING ERRCODE = '42501', DETAIL = 'user_disabled';
  END IF;

  SELECT ui.user_id INTO v_existing_uid
  FROM mcp.user_identities ui
  WHERE ui.issuer = v_issuer AND ui.subject = v_subject
  FOR UPDATE;

  IF FOUND AND v_existing_uid <> p_user_id THEN
    RAISE EXCEPTION 'OIDC identity is already linked to another user'
      USING ERRCODE = '23505', DETAIL = 'identity_already_linked';
  END IF;

  IF v_email_verified AND EXISTS (
    SELECT 1
    FROM mcp.user_identities ui
    WHERE ui.email_verified
      AND ui.email <> ''
      AND lower(btrim(ui.email)) = lower(v_email)
      AND ui.user_id <> p_user_id
  ) THEN
    RAISE EXCEPTION 'Verified email already belongs to an existing account'
      USING ERRCODE = '23505', DETAIL = 'verified_email_exists';
  END IF;

  INSERT INTO mcp.user_identities (issuer, subject, user_id, email, email_verified, last_login_at)
  VALUES (
    v_issuer,
    v_subject,
    p_user_id,
    CASE WHEN v_email_verified THEN v_email ELSE '' END,
    v_email_verified,
    now()
  )
  ON CONFLICT (issuer, subject) DO UPDATE
    SET email          = CASE
                           WHEN EXCLUDED.email_verified AND EXCLUDED.email <> '' THEN EXCLUDED.email
                           ELSE mcp.user_identities.email
                         END,
        email_verified = CASE
                           WHEN EXCLUDED.email_verified AND EXCLUDED.email <> '' THEN TRUE
                           ELSE mcp.user_identities.email_verified
                         END,
        last_login_at  = now()
    WHERE mcp.user_identities.user_id = EXCLUDED.user_id
  RETURNING (xmax = 0) INTO v_inserted;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'OIDC identity is already linked to another user'
      USING ERRCODE = '23505', DETAIL = 'identity_already_linked';
  END IF;

  INSERT INTO context.audit_log (
    table_name, action, item_id, item_version, space,
    changed_by, actor_app, change_reason, changed_fields, old_data, new_data
  )
  VALUES (
    'mcp.user_identities',
    CASE WHEN v_inserted THEN 'INSERT' ELSE 'UPDATE' END,
    NULL,
    NULL,
    v_user.username,
    v_user.username,
    v_app,
    COALESCE(v_reason, 'Identity linked'),
    ARRAY['issuer', 'subject'],
    NULL,
    jsonb_build_object('user_id', p_user_id, 'issuer', v_issuer, 'subject', v_subject)
  );
END;
$$;

CREATE OR REPLACE FUNCTION mcp.unlink_oidc_identity(
  p_user_id UUID,
  p_issuer  TEXT,
  p_subject TEXT
)
RETURNS VOID
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, context, mcp AS $$
DECLARE
  v_issuer        TEXT := btrim(COALESCE(p_issuer, ''));
  v_subject       TEXT := btrim(COALESCE(p_subject, ''));
  v_app           TEXT := NULLIF(COALESCE(NULLIF(btrim(COALESCE(pg_catalog.current_setting('lifecontext.actor', true), '')), ''), NULLIF(btrim(COALESCE(pg_catalog.current_setting('application_name', true), '')), '')), '');
  v_reason        TEXT := NULLIF(btrim(COALESCE(pg_catalog.current_setting('lifecontext.reason', true), '')), '');
  v_user          context.users%ROWTYPE;
  v_total_ids     INTEGER;
  v_target_exists BOOLEAN;
BEGIN
  IF p_user_id IS NULL THEN
    RAISE EXCEPTION 'User account is missing or disabled'
      USING ERRCODE = '42501', DETAIL = 'user_disabled';
  END IF;

  IF v_issuer = '' OR v_subject = '' THEN
    RAISE EXCEPTION 'OIDC identity not found'
      USING ERRCODE = '02000', DETAIL = 'identity_not_found';
  END IF;

  SELECT u.* INTO v_user
  FROM context.users u
  WHERE u.id = p_user_id
  FOR UPDATE;

  IF NOT FOUND OR NOT v_user.enabled THEN
    RAISE EXCEPTION 'User account is missing or disabled'
      USING ERRCODE = '42501', DETAIL = 'user_disabled';
  END IF;

  SELECT
    COUNT(*)::INTEGER,
    BOOL_OR(ui.issuer = v_issuer AND ui.subject = v_subject)
  INTO v_total_ids, v_target_exists
  FROM (
    SELECT issuer, subject
    FROM mcp.user_identities
    WHERE user_id = p_user_id
    ORDER BY issuer ASC, subject ASC
    FOR UPDATE
  ) ui;

  IF NOT COALESCE(v_target_exists, FALSE) THEN
    RAISE EXCEPTION 'OIDC identity not found for user %', p_user_id
      USING ERRCODE = '02000', DETAIL = 'identity_not_found';
  END IF;

  IF v_total_ids <= 1 THEN
    RAISE EXCEPTION 'Cannot unlink the last remaining OIDC identity'
      USING ERRCODE = '23514', DETAIL = 'last_identity';
  END IF;

  DELETE FROM mcp.user_identities
  WHERE user_id = p_user_id
    AND issuer = v_issuer
    AND subject = v_subject;

  UPDATE mcp.web_sessions
  SET revoked_at = now()
  WHERE user_id = p_user_id
    AND identity_issuer = v_issuer
    AND identity_subject = v_subject
    AND revoked_at IS NULL;

  INSERT INTO context.audit_log (
    table_name, action, item_id, item_version, space,
    changed_by, actor_app, change_reason, changed_fields, old_data, new_data
  )
  VALUES (
    'mcp.user_identities',
    'DELETE',
    NULL,
    NULL,
    v_user.username,
    v_user.username,
    v_app,
    COALESCE(v_reason, 'Identity unlinked'),
    ARRAY['issuer', 'subject'],
    jsonb_build_object('user_id', p_user_id, 'issuer', v_issuer, 'subject', v_subject),
    NULL
  );
END;
$$;

-- Explicitly revoke PUBLIC execute on all new/recreated functions
REVOKE ALL ON FUNCTION
  context.acting_scopes(),
  context.has_scope(TEXT),
  context.item_has_secret(UUID),
  context.vault_parent_item_meta(UUID, BOOLEAN),
  context.revoke_my_sessions(),
  context.item_current_space(UUID),
  context.whoami(),
  context.trg_users_before_write(),
  context.trg_audit_users(),
  context.trg_guard_vault_space_move(),
  vault.log_secret_read(UUID, INTEGER, TEXT, TEXT[]),
  mcp.touch_identity_login(TEXT, TEXT),
  mcp.advance_identity_tokens_valid_after(TEXT, TEXT),
  mcp.provision_oidc_user(TEXT, TEXT, TEXT, TEXT, TEXT, BOOLEAN, TEXT[]),
  mcp.redeem_invite(BYTEA, TEXT, TEXT, TEXT, BOOLEAN),
  mcp.link_oidc_identity(UUID, TEXT, TEXT, TEXT, BOOLEAN),
  mcp.unlink_oidc_identity(UUID, TEXT, TEXT)
FROM PUBLIC;

-- ============================================================================
-- 4. Complete 10-Table AS RESTRICTIVE + Updated PERMISSIVE RLS Policies
-- ============================================================================

-- 4.1 context.items (AS RESTRICTIVE TO lifecontext_user; inherited by lifecontext_vault)
DROP POLICY IF EXISTS rls_items_scope_select ON context.items;
CREATE POLICY rls_items_scope_select ON context.items
  AS RESTRICTIVE FOR SELECT
  USING (context.has_scope('context:read'));

DROP POLICY IF EXISTS rls_items_scope_insert ON context.items;
CREATE POLICY rls_items_scope_insert ON context.items
  AS RESTRICTIVE FOR INSERT
  WITH CHECK (context.has_scope('context:write'));

DROP POLICY IF EXISTS rls_items_scope_update ON context.items;
CREATE POLICY rls_items_scope_update ON context.items
  AS RESTRICTIVE FOR UPDATE
  USING (context.has_scope('context:write'))
  WITH CHECK (context.has_scope('context:write'));

-- 4.2 context.circles
DROP POLICY IF EXISTS rls_circles_scope_select ON context.circles;
CREATE POLICY rls_circles_scope_select ON context.circles
  AS RESTRICTIVE FOR SELECT
  USING (context.has_scope('context:read'));

DROP POLICY IF EXISTS rls_circles_scope_insert ON context.circles;
CREATE POLICY rls_circles_scope_insert ON context.circles
  AS RESTRICTIVE FOR INSERT
  WITH CHECK (context.has_scope('context:write'));

DROP POLICY IF EXISTS rls_circles_scope_update ON context.circles;
CREATE POLICY rls_circles_scope_update ON context.circles
  AS RESTRICTIVE FOR UPDATE
  USING (context.has_scope('context:write'))
  WITH CHECK (context.has_scope('context:write'));

-- 4.3 context.item_links
DROP POLICY IF EXISTS rls_item_links_scope_select ON context.item_links;
CREATE POLICY rls_item_links_scope_select ON context.item_links
  AS RESTRICTIVE FOR SELECT
  USING (context.has_scope('context:read'));

DROP POLICY IF EXISTS rls_item_links_scope_insert ON context.item_links;
CREATE POLICY rls_item_links_scope_insert ON context.item_links
  AS RESTRICTIVE FOR INSERT
  WITH CHECK (context.has_scope('context:write'));

DROP POLICY IF EXISTS rls_item_links_scope_update ON context.item_links;
CREATE POLICY rls_item_links_scope_update ON context.item_links
  AS RESTRICTIVE FOR UPDATE
  USING (context.has_scope('context:write'))
  WITH CHECK (context.has_scope('context:write'));

DROP POLICY IF EXISTS rls_item_links_scope_delete ON context.item_links;
CREATE POLICY rls_item_links_scope_delete ON context.item_links
  AS RESTRICTIVE FOR DELETE
  USING (context.has_scope('context:write'));

-- 4.4 context.circle_members
DROP POLICY IF EXISTS rls_circle_members_scope_select ON context.circle_members;
CREATE POLICY rls_circle_members_scope_select ON context.circle_members
  AS RESTRICTIVE FOR SELECT
  USING (context.has_scope('context:read'));

DROP POLICY IF EXISTS rls_circle_members_scope_insert ON context.circle_members;
CREATE POLICY rls_circle_members_scope_insert ON context.circle_members
  AS RESTRICTIVE FOR INSERT
  WITH CHECK (context.has_scope('sharing:write'));

DROP POLICY IF EXISTS rls_circle_members_scope_update ON context.circle_members;
CREATE POLICY rls_circle_members_scope_update ON context.circle_members
  AS RESTRICTIVE FOR UPDATE
  USING (context.has_scope('sharing:write'))
  WITH CHECK (context.has_scope('sharing:write'));

DROP POLICY IF EXISTS rls_circle_members_scope_delete ON context.circle_members;
CREATE POLICY rls_circle_members_scope_delete ON context.circle_members
  AS RESTRICTIVE FOR DELETE
  USING (context.has_scope('sharing:write'));

-- 4.5 context.item_members
DROP POLICY IF EXISTS rls_item_members_scope_select ON context.item_members;
CREATE POLICY rls_item_members_scope_select ON context.item_members
  AS RESTRICTIVE FOR SELECT
  USING (context.has_scope('context:read'));

DROP POLICY IF EXISTS rls_item_members_scope_insert ON context.item_members;
CREATE POLICY rls_item_members_scope_insert ON context.item_members
  AS RESTRICTIVE FOR INSERT
  WITH CHECK (context.has_scope('sharing:write'));

DROP POLICY IF EXISTS rls_item_members_scope_update ON context.item_members;
CREATE POLICY rls_item_members_scope_update ON context.item_members
  AS RESTRICTIVE FOR UPDATE
  USING (context.has_scope('sharing:write'))
  WITH CHECK (context.has_scope('sharing:write'));

DROP POLICY IF EXISTS rls_item_members_scope_delete ON context.item_members;
CREATE POLICY rls_item_members_scope_delete ON context.item_members
  AS RESTRICTIVE FOR DELETE
  USING (context.has_scope('sharing:write'));

-- 4.6 context.item_circles (narrow initial-space INSERT exception for `context:write`)
DROP POLICY IF EXISTS rls_item_circles_scope_select ON context.item_circles;
CREATE POLICY rls_item_circles_scope_select ON context.item_circles
  AS RESTRICTIVE FOR SELECT
  USING (context.has_scope('context:read'));

DROP POLICY IF EXISTS rls_item_circles_scope_insert ON context.item_circles;
CREATE POLICY rls_item_circles_scope_insert ON context.item_circles
  AS RESTRICTIVE FOR INSERT
  WITH CHECK (
    context.has_scope('sharing:write')
    OR (
      context.has_scope('context:write')
      AND circle = context.item_current_space(item_id)
    )
  );

DROP POLICY IF EXISTS rls_item_circles_scope_update ON context.item_circles;
CREATE POLICY rls_item_circles_scope_update ON context.item_circles
  AS RESTRICTIVE FOR UPDATE
  USING (context.has_scope('sharing:write'))
  WITH CHECK (context.has_scope('sharing:write'));

DROP POLICY IF EXISTS rls_item_circles_scope_delete ON context.item_circles;
CREATE POLICY rls_item_circles_scope_delete ON context.item_circles
  AS RESTRICTIVE FOR DELETE
  USING (context.has_scope('sharing:write'));

-- 4.7 vault.secrets (PERMISSIVE updated + AS RESTRICTIVE TO lifecontext_vault)
DROP POLICY IF EXISTS rls_vault_secrets_select ON vault.secrets;
CREATE POLICY rls_vault_secrets_select ON vault.secrets
  FOR SELECT
  USING (
    context.my_is_enabled()
    AND pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE')
    AND context.my_item_access(item_id) >= 1
  );

DROP POLICY IF EXISTS rls_vault_secrets_insert ON vault.secrets;
CREATE POLICY rls_vault_secrets_insert ON vault.secrets
  FOR INSERT
  WITH CHECK (
    context.my_is_enabled()
    AND pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE')
    AND context.my_item_access(item_id) >= 2
  );

DROP POLICY IF EXISTS rls_vault_secrets_update ON vault.secrets;
CREATE POLICY rls_vault_secrets_update ON vault.secrets
  FOR UPDATE
  USING (
    context.my_is_enabled()
    AND pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE')
    AND context.my_item_access(item_id) >= 2
  )
  WITH CHECK (
    context.my_is_enabled()
    AND pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE')
    AND context.my_item_access(item_id) >= 2
  );

DROP POLICY IF EXISTS rls_vault_secrets_scope_select ON vault.secrets;
CREATE POLICY rls_vault_secrets_scope_select ON vault.secrets
  AS RESTRICTIVE FOR SELECT
  USING (context.has_scope('vault:read'));

DROP POLICY IF EXISTS rls_vault_secrets_scope_insert ON vault.secrets;
CREATE POLICY rls_vault_secrets_scope_insert ON vault.secrets
  AS RESTRICTIVE FOR INSERT
  WITH CHECK (context.has_scope('vault:write'));

DROP POLICY IF EXISTS rls_vault_secrets_scope_update ON vault.secrets;
CREATE POLICY rls_vault_secrets_scope_update ON vault.secrets
  AS RESTRICTIVE FOR UPDATE
  USING (context.has_scope('vault:write'))
  WITH CHECK (context.has_scope('vault:write'));

-- 4.8 vault.files (PERMISSIVE updated + AS RESTRICTIVE TO lifecontext_vault)
DROP POLICY IF EXISTS rls_vault_files_select ON vault.files;
CREATE POLICY rls_vault_files_select ON vault.files
  FOR SELECT
  USING (
    context.my_is_enabled()
    AND pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE')
    AND context.my_item_access(item_id) >= 1
  );

DROP POLICY IF EXISTS rls_vault_files_insert ON vault.files;
CREATE POLICY rls_vault_files_insert ON vault.files
  FOR INSERT
  WITH CHECK (
    context.my_is_enabled()
    AND pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE')
    AND context.my_item_access(item_id) >= 2
  );

DROP POLICY IF EXISTS rls_vault_files_update ON vault.files;
CREATE POLICY rls_vault_files_update ON vault.files
  FOR UPDATE
  USING (
    context.my_is_enabled()
    AND pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE')
    AND context.my_item_access(item_id) >= 2
  )
  WITH CHECK (
    context.my_is_enabled()
    AND pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE')
    AND context.my_item_access(item_id) >= 2
  );

DROP POLICY IF EXISTS rls_vault_files_scope_select ON vault.files;
CREATE POLICY rls_vault_files_scope_select ON vault.files
  AS RESTRICTIVE FOR SELECT
  USING (context.has_scope('vault:read'));

DROP POLICY IF EXISTS rls_vault_files_scope_insert ON vault.files;
CREATE POLICY rls_vault_files_scope_insert ON vault.files
  AS RESTRICTIVE FOR INSERT
  WITH CHECK (context.has_scope('vault:write'));

DROP POLICY IF EXISTS rls_vault_files_scope_update ON vault.files;
CREATE POLICY rls_vault_files_scope_update ON vault.files
  AS RESTRICTIVE FOR UPDATE
  USING (context.has_scope('vault:write'))
  WITH CHECK (context.has_scope('vault:write'));

-- 4.9 vault.secret_versions (PERMISSIVE updated + AS RESTRICTIVE TO lifecontext_vault)
DROP POLICY IF EXISTS rls_vault_secret_versions_select ON vault.secret_versions;
CREATE POLICY rls_vault_secret_versions_select ON vault.secret_versions
  FOR SELECT
  USING (
    context.my_is_enabled()
    AND pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE')
    AND context.my_item_access(item_id) >= 1
    AND version >= context.my_secret_from_version(item_id)
  );

DROP POLICY IF EXISTS rls_vault_secret_versions_scope_select ON vault.secret_versions;
CREATE POLICY rls_vault_secret_versions_scope_select ON vault.secret_versions
  AS RESTRICTIVE FOR SELECT
  USING (context.has_scope('vault:read'));

-- 4.10 context.audit_log (PERMISSIVE updated + branch-aware AS RESTRICTIVE TO lifecontext_user)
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
        context.my_is_enabled()
        AND pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE')
        AND context.my_item_access(item_id) >= 1
        AND (
          context.my_secret_from_version(item_id) = 1
          OR COALESCE(item_version, 0) >= context.my_secret_from_version(item_id)
          OR (action = 'READ' AND changed_at >= context.my_item_added_at(item_id))
        )

      WHEN table_name = 'vault.files' THEN
        context.my_is_enabled()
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
        context.my_is_enabled()
        AND COALESCE(
          NULLIF(new_data->>'user_id', ''),
          NULLIF(old_data->>'user_id', '')
        ) = context.acting_user_id()::TEXT

      ELSE FALSE
    END
  );

DROP POLICY IF EXISTS rls_audit_log_scope_select ON context.audit_log;
CREATE POLICY rls_audit_log_scope_select ON context.audit_log
  AS RESTRICTIVE FOR SELECT
  USING (
    CASE
      WHEN table_name IN (
        'context.items', 'context.circles', 'context.circle_members',
        'context.item_members', 'context.item_circles', 'context.item_links'
      ) THEN context.has_scope('context:read')
      WHEN table_name IN ('vault.secrets', 'vault.files')
        THEN context.has_scope('vault:read')
      WHEN table_name IN ('context.users', 'mcp.user_invites', 'mcp.user_identities')
        THEN context.has_scope('console:full')
      ELSE FALSE
    END
  );

-- ============================================================================
-- 5. Drop Legacy Broker Tables, Runtime Admin RPCs & Removed Columns
-- ============================================================================

DROP FUNCTION IF EXISTS context.admin_list_users();
DROP FUNCTION IF EXISTS context.admin_create_user(TEXT, TEXT, BOOLEAN, BOOLEAN);
DROP FUNCTION IF EXISTS context.admin_update_user(UUID, TEXT, BOOLEAN, BOOLEAN, BOOLEAN, TEXT);
DROP FUNCTION IF EXISTS context.admin_create_invite(BYTEA, UUID, TEXT[], INTEGER);
DROP FUNCTION IF EXISTS context.admin_revoke_invite(UUID);
DROP FUNCTION IF EXISTS context.admin_unlink_identity(UUID, TEXT, TEXT);
DROP FUNCTION IF EXISTS context.revoke_user_sessions(UUID);
DROP FUNCTION IF EXISTS context.my_is_admin();
DROP FUNCTION IF EXISTS context.my_can_access_vault();
DROP FUNCTION IF EXISTS mcp.bind_legacy_issuer(TEXT);

DROP TABLE IF EXISTS mcp.refresh_tokens;
DROP TABLE IF EXISTS mcp.oauth_clients;

DROP INDEX IF EXISTS context.idx_context_users_admins;
ALTER TABLE context.users
  DROP COLUMN is_admin,
  DROP COLUMN can_access_vault;

COMMENT ON TABLE context.users IS
  'SQL-managed user accounts with immutable UUIDv7 id, renameable unique username, enabled flag, tokens_valid_after cutoff, and optional merged_into_user_id tombstone. Runtime proxy reads solely via mcp.users_ro; account lifecycle operations run offline via CLI.';

-- ============================================================================
-- 6. Updated `context.grant_static_roles()` (Strict Two-Way Schema Firewall)
-- ============================================================================

CREATE OR REPLACE FUNCTION context.grant_static_roles()
RETURNS VOID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, context, vault, mcp, ingest AS $$
BEGIN
  -- 1. Runtime proxy role: lifecontext_mcp (ZERO USAGE on context and vault!)
  IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'lifecontext_mcp') THEN
    REVOKE ALL ON SCHEMA context, vault FROM lifecontext_mcp;
    REVOKE ALL ON FUNCTION context.assert_upload_publishable(UUID, TEXT) FROM lifecontext_mcp;

    GRANT USAGE ON SCHEMA mcp, ingest TO lifecontext_mcp;

    REVOKE ALL ON TABLE mcp.users_ro, mcp.user_identities, mcp.user_invites FROM lifecontext_mcp;
    GRANT SELECT ON mcp.users_ro, mcp.user_identities, mcp.user_invites TO lifecontext_mcp;

    REVOKE ALL ON TABLE
      mcp.web_sessions,
      mcp.auth_transactions,
      mcp.logout_token_jtis,
      mcp.blob_uploads,
      mcp.blob_upload_parts
    FROM lifecontext_mcp;
    GRANT SELECT, INSERT, UPDATE, DELETE ON
      mcp.web_sessions,
      mcp.auth_transactions,
      mcp.logout_token_jtis,
      mcp.blob_uploads,
      mcp.blob_upload_parts
    TO lifecontext_mcp;

    REVOKE ALL ON TABLE mcp.auth_audit_log FROM lifecontext_mcp;
    GRANT SELECT, INSERT ON mcp.auth_audit_log TO lifecontext_mcp;
    GRANT USAGE, SELECT ON SEQUENCE mcp.auth_audit_log_id_seq TO lifecontext_mcp;

    GRANT SELECT, INSERT, UPDATE, DELETE ON ingest.sources, ingest.imap_cursors TO lifecontext_mcp;

    REVOKE ALL ON TABLE ingest.audit_log FROM lifecontext_mcp;
    GRANT SELECT, INSERT ON ingest.audit_log TO lifecontext_mcp;

    REVOKE ALL ON TABLE ingest.email_triage FROM lifecontext_mcp;
    GRANT SELECT, INSERT, DELETE ON ingest.email_triage TO lifecontext_mcp;

    GRANT EXECUTE ON FUNCTION
      mcp.touch_identity_login(TEXT, TEXT),
      mcp.advance_identity_tokens_valid_after(TEXT, TEXT),
      mcp.redeem_invite(BYTEA, TEXT, TEXT, TEXT, BOOLEAN),
      mcp.provision_oidc_user(TEXT, TEXT, TEXT, TEXT, TEXT, BOOLEAN, TEXT[]),
      mcp.link_oidc_identity(UUID, TEXT, TEXT, TEXT, BOOLEAN),
      mcp.unlink_oidc_identity(UUID, TEXT, TEXT),
      mcp.check_file_published(UUID, TEXT)
    TO lifecontext_mcp;
  END IF;

  -- 2. Base user capability role: lifecontext_user (ZERO USAGE on vault, mcp, ingest; ZERO grants on context.users)
  IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'lifecontext_user') THEN
    REVOKE ALL ON SCHEMA vault, mcp, ingest FROM lifecontext_user;
    REVOKE ALL ON TABLE context.users FROM lifecontext_user;
    REVOKE ALL ON TABLE mcp.blob_uploads, mcp.blob_upload_parts FROM lifecontext_user;
    REVOKE ALL ON FUNCTION mcp.check_file_published(UUID, TEXT) FROM lifecontext_user;
    REVOKE ALL ON FUNCTION context.vault_parent_item_meta(UUID, BOOLEAN) FROM lifecontext_user;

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
      context.acting_scopes(),
      context.has_scope(TEXT),
      context.my_is_enabled(),
      context.user_exists(TEXT),
      context.resolve_user_id(TEXT),
      context.item_has_secret(UUID),
      context.revoke_my_sessions(),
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
      context.assert_upload_publishable(UUID, TEXT)
    TO lifecontext_user;
  END IF;

  -- 3. Vault capability role: lifecontext_vault (inherits lifecontext_user + vault.* + vault_parent_item_meta)
  IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'lifecontext_vault') THEN
    REVOKE ALL ON SCHEMA mcp, ingest FROM lifecontext_vault;
    REVOKE ALL ON TABLE context.users FROM lifecontext_vault;
    REVOKE ALL ON TABLE mcp.blob_uploads, mcp.blob_upload_parts FROM lifecontext_vault;
    REVOKE ALL ON FUNCTION mcp.check_file_published(UUID, TEXT) FROM lifecontext_vault;

    GRANT USAGE ON SCHEMA vault TO lifecontext_vault;

    REVOKE ALL ON TABLE vault.secrets, vault.files, vault.secret_versions FROM lifecontext_vault;
    GRANT SELECT, INSERT, UPDATE ON vault.secrets, vault.files TO lifecontext_vault;
    GRANT SELECT ON vault.active_files, vault.secret_versions TO lifecontext_vault;
    GRANT EXECUTE ON FUNCTION
      vault.log_secret_read(UUID, INTEGER, TEXT, TEXT[]),
      context.vault_parent_item_meta(UUID, BOOLEAN),
      context.assert_upload_publishable(UUID, TEXT)
    TO lifecontext_vault;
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

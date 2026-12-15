-- Append-only secret versioning for vault.secrets (PostgreSQL 18).
--
-- Design:
--   - Adds monotonic `version` counter to `vault.secrets` (bumped on meaningful data changes; no-ops ignored).
--   - Stores full JSONB snapshots strictly inside `vault.secret_versions` (NEVER in `context.audit_log`,
--     which remains key-names-only!).
--   - Captures `space` at write time on every `vault.secret_versions` row so pre-share private secret
--     snapshots remain invisible under RLS if an item is later promoted to `family` or `home`.
--   - Append-only & tamper-proof: app roles receive `SELECT`-only grant; writes happen solely via
--     `SECURITY DEFINER` trigger `context.trg_audit_vault()`.

ALTER TABLE vault.secrets
  ADD COLUMN IF NOT EXISTS version INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1);

CREATE TABLE IF NOT EXISTS vault.secret_versions (
  id             BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  item_id        UUID NOT NULL REFERENCES context.items(id),
  version        INTEGER NOT NULL CHECK (version >= 1),
  space          TEXT NOT NULL,
  data           JSONB NOT NULL CHECK (jsonb_typeof(data) = 'object'),
  changed_fields TEXT[] NOT NULL DEFAULT '{}',
  changed_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  changed_by     TEXT NOT NULL,
  actor_app      TEXT,
  change_reason  TEXT,
  UNIQUE (item_id, version)
);

CREATE INDEX IF NOT EXISTS idx_vault_secret_versions_item_ver
  ON vault.secret_versions (item_id, version DESC);

ALTER TABLE vault.secret_versions ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON TABLE vault.secret_versions FROM PUBLIC;

DROP POLICY IF EXISTS rls_vault_secret_versions_select ON vault.secret_versions;

CREATE POLICY rls_vault_secret_versions_select ON vault.secret_versions
  FOR SELECT
  USING (
    EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'space_' || space)
    AND pg_catalog.pg_has_role(current_user, 'space_' || space, 'MEMBER')
    AND pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE')
  );

-- Backfill every existing vault.secrets row as v1 so existing secrets immediately have history.
INSERT INTO vault.secret_versions (
  item_id, version, space, data, changed_fields, changed_at, changed_by, actor_app, change_reason
)
SELECT
  s.item_id,
  s.version,
  i.space,
  s.data,
  COALESCE(ARRAY(SELECT k FROM jsonb_object_keys(s.data) AS k ORDER BY k), '{}'::TEXT[]),
  s.updated_at,
  s.updated_by,
  NULL,
  'Initial backfill'
FROM vault.secrets s
JOIN context.items i ON i.id = s.item_id
ON CONFLICT (item_id, version) DO NOTHING;

-- Bump vault.secrets.version on meaningful data changes; preserve version/timestamps on no-ops.
CREATE OR REPLACE FUNCTION context.trg_vault_secrets_before_write()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY INVOKER AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    NEW.version    := 1;
    NEW.updated_by := current_user;
    NEW.updated_at := now();
  ELSE
    NEW.item_id := OLD.item_id;
    IF NEW.data IS DISTINCT FROM OLD.data THEN
      NEW.version    := OLD.version + 1;
      NEW.updated_by := current_user;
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

-- Vault audit trigger:
--   - context.audit_log: key names ONLY for vault.secrets; metadata ONLY for vault.files (NEVER secrets or bytes!)
--   - vault.secret_versions: full versioned JSONB snapshot on INSERT and meaningful UPDATE of vault.secrets.
CREATE OR REPLACE FUNCTION context.trg_audit_vault()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, context, vault AS $$
DECLARE
  v_table   TEXT := TG_TABLE_SCHEMA || '.' || TG_TABLE_NAME;
  v_actor   TEXT := context.acting_role();
  v_app     TEXT := NULLIF(COALESCE(NULLIF(btrim(COALESCE(pg_catalog.current_setting('lifecontext.actor', true), '')), ''), NULLIF(btrim(COALESCE(pg_catalog.current_setting('application_name', true), '')), '')), '');
  v_reason  TEXT := NULLIF(btrim(COALESCE(pg_catalog.current_setting('lifecontext.reason', true), '')), '');
  v_item_id UUID := COALESCE(NEW.item_id, OLD.item_id);
  v_ver     INTEGER := NULL;
  v_space   TEXT;
  v_changed TEXT[] := '{}';
  v_old     JSONB;
  v_new     JSONB;
BEGIN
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
    v_table,
    TG_OP,
    v_item_id,
    v_ver,
    v_space,
    v_actor,
    v_app,
    v_reason,
    v_changed,
    v_old,
    v_new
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

REVOKE ALL ON FUNCTION context.trg_audit_vault() FROM PUBLIC;

-- Allow READ audit entries in context.audit_log for vault secret accesses.
-- Note: context.item_versions filters `action IN ('INSERT', 'UPDATE')`, so READ rows never pollute item_versions.
ALTER TABLE context.audit_log DROP CONSTRAINT IF EXISTS audit_log_action_check;
ALTER TABLE context.audit_log ADD CONSTRAINT audit_log_action_check
  CHECK (action IN ('INSERT', 'UPDATE', 'DELETE', 'READ'));

-- Append-only secret read audit logger (SECURITY DEFINER; key names ONLY, never secret values).
-- Evaluates caller privileges via context.acting_role() (not current_user, which is the function owner).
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
  v_caller TEXT := context.acting_role();
  v_app    TEXT := NULLIF(COALESCE(NULLIF(btrim(COALESCE(pg_catalog.current_setting('lifecontext.actor', true), '')), ''), NULLIF(btrim(COALESCE(pg_catalog.current_setting('application_name', true), '')), '')), '');
  v_reason TEXT := NULLIF(btrim(COALESCE(pg_catalog.current_setting('lifecontext.reason', true), '')), '');
  v_keys   TEXT[];
BEGIN
  IF p_space IS NULL
     OR NOT pg_catalog.has_schema_privilege(v_caller, 'vault', 'USAGE')
     OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'space_' || p_space)
     OR NOT pg_catalog.pg_has_role(v_caller, 'space_' || p_space, 'MEMBER') THEN
    RAISE EXCEPTION 'permission denied for vault secret read audit'
      USING ERRCODE = '42501';
  END IF;

  v_keys := COALESCE(
    ARRAY(SELECT DISTINCT k FROM unnest(COALESCE(p_keys, '{}'::TEXT[])) AS k ORDER BY k),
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

REVOKE ALL ON FUNCTION vault.log_secret_read(UUID, INTEGER, TEXT, TEXT[]) FROM PUBLIC;

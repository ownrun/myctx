-- Reverse 20261213000008_security_hardening.up.sql:
-- remove added check constraints and vault space-move guard, restore migration 07 vault.log_secret_read().

ALTER TABLE ingest.audit_log DROP CONSTRAINT IF EXISTS chk_ingest_audit_log_non_empty;
ALTER TABLE ingest.sources DROP CONSTRAINT IF EXISTS chk_ingest_sources_key_version;
ALTER TABLE ingest.sources DROP CONSTRAINT IF EXISTS chk_ingest_sources_kind;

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
  v_valid  BOOLEAN;
BEGIN
  IF p_space IS NULL
     OR p_version IS NULL
     OR NOT pg_catalog.has_schema_privilege(v_caller, 'vault', 'USAGE')
     OR context._item_access_for_role(p_item_id, v_caller) < 1 THEN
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
        AND sv.version >= context._secret_from_version_for_role(p_item_id, v_caller)
    )
  ) INTO v_valid;

  IF NOT COALESCE(v_valid, FALSE) THEN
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

DROP TRIGGER IF EXISTS trg_items_guard_vault_space_move ON context.items;
DROP FUNCTION IF EXISTS context.trg_guard_vault_space_move();

ALTER TABLE vault.secrets DROP CONSTRAINT IF EXISTS secrets_data_max_bytes;

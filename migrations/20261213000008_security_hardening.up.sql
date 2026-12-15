-- Security hardening for public internet deployment:
--   1. Bound `vault.secrets.data` size at the database layer (64 KiB) so repeated `merge: true`
--      writes cannot grow JSONB snapshots without bound.
--   2. Prevent non-vault roles (e.g. `kid1`) from moving `context.items` that have attached
--      `vault.secrets` or `vault.files` across spaces.
--   3. Harden `vault.log_secret_read` to verify `p_item_id` belongs to `p_space` and bound `p_keys`.

-- 1. Enforce 64 KiB maximum serialized size on `vault.secrets.data`.
ALTER TABLE vault.secrets DROP CONSTRAINT IF EXISTS secrets_data_max_bytes;
ALTER TABLE vault.secrets ADD CONSTRAINT secrets_data_max_bytes
  CHECK (octet_length(data::text) <= 65536);

-- 2. Block non-vault roles from changing `space` on items that own vault secrets or files.
CREATE OR REPLACE FUNCTION context.trg_guard_vault_space_move()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, context, vault AS $$
DECLARE
  v_caller TEXT := context.acting_role();
BEGIN
  IF NEW.space IS DISTINCT FROM OLD.space
     AND NOT pg_catalog.has_schema_privilege(v_caller, 'vault', 'USAGE') THEN
    IF EXISTS (SELECT 1 FROM vault.secrets WHERE item_id = OLD.id)
       OR EXISTS (SELECT 1 FROM vault.files WHERE item_id = OLD.id) THEN
      RAISE EXCEPTION 'permission denied: cannot move item with vault attachments without vault access'
        USING ERRCODE = '42501';
    END IF;
  END IF;
  RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION context.trg_guard_vault_space_move() FROM PUBLIC;

DROP TRIGGER IF EXISTS trg_items_guard_vault_space_move ON context.items;
CREATE TRIGGER trg_items_guard_vault_space_move
  BEFORE UPDATE OF space ON context.items
  FOR EACH ROW
  EXECUTE FUNCTION context.trg_guard_vault_space_move();

-- 3. Harden `vault.log_secret_read`: preserve circles/item ACL + exact (version, space) verification
--    from migration 07, and bound `p_keys` (<= 64 distinct keys, <= 128 chars each).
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
  IF p_item_id IS NULL
     OR p_space IS NULL
     OR p_version IS NULL
     OR NOT pg_catalog.has_schema_privilege(v_caller, 'vault', 'USAGE')
     OR context._item_access_for_role(p_item_id, v_caller) < 1 THEN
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
        AND sv.version >= context._secret_from_version_for_role(p_item_id, v_caller)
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

REVOKE ALL ON FUNCTION vault.log_secret_read(UUID, INTEGER, TEXT, TEXT[]) FROM PUBLIC;

-- 4. Enforce enum-equivalent CHECK constraints on `ingest.sources` and `ingest.audit_log`
--    (keeps future migrations zero-downtime compared to PostgreSQL ENUM types).
ALTER TABLE ingest.sources DROP CONSTRAINT IF EXISTS chk_ingest_sources_kind;
ALTER TABLE ingest.sources ADD CONSTRAINT chk_ingest_sources_kind
  CHECK (kind IN ('imap'));

ALTER TABLE ingest.sources DROP CONSTRAINT IF EXISTS chk_ingest_sources_key_version;
ALTER TABLE ingest.sources ADD CONSTRAINT chk_ingest_sources_key_version
  CHECK (key_version IN (1, 2));

ALTER TABLE ingest.audit_log DROP CONSTRAINT IF EXISTS chk_ingest_audit_log_non_empty;
ALTER TABLE ingest.audit_log ADD CONSTRAINT chk_ingest_audit_log_non_empty
  CHECK (length(btrim(action)) > 0 AND length(btrim(actor)) > 0);

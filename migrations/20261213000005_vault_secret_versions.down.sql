-- Reverse 20261213000005_vault_secret_versions.up.sql:
-- drop vault.log_secret_read and vault.secret_versions, restore migration 01 vault triggers and audit check.

DROP FUNCTION IF EXISTS vault.log_secret_read(UUID, INTEGER, TEXT, TEXT[]);

ALTER TABLE context.audit_log DROP CONSTRAINT IF EXISTS audit_log_action_check;
ALTER TABLE context.audit_log ADD CONSTRAINT audit_log_action_check
  CHECK (action IN ('INSERT', 'UPDATE', 'DELETE'));

CREATE OR REPLACE FUNCTION context.trg_audit_vault()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER
SET search_path = context, vault, pg_catalog AS $$
DECLARE
  v_table   TEXT := TG_TABLE_SCHEMA || '.' || TG_TABLE_NAME;
  v_actor   TEXT := context.acting_role();
  v_app     TEXT := NULLIF(COALESCE(NULLIF(btrim(COALESCE(pg_catalog.current_setting('lifecontext.actor', true), '')), ''), NULLIF(btrim(COALESCE(pg_catalog.current_setting('application_name', true), '')), '')), '');
  v_reason  TEXT := NULLIF(btrim(COALESCE(pg_catalog.current_setting('lifecontext.reason', true), '')), '');
  v_item_id UUID := COALESCE(NEW.item_id, OLD.item_id);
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

  INSERT INTO context.audit_log (table_name, action, item_id, space, changed_by, actor_app, change_reason, changed_fields, old_data, new_data)
  VALUES (v_table, TG_OP, v_item_id, v_space, v_actor, v_app, v_reason, v_changed, v_old, v_new);
  RETURN COALESCE(NEW, OLD);
END;
$$;

REVOKE ALL ON FUNCTION context.trg_audit_vault() FROM PUBLIC;

CREATE OR REPLACE FUNCTION context.trg_vault_secrets_before_write()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY INVOKER AS $$
BEGIN
  NEW.updated_by := current_user;
  NEW.updated_at := now();
  RETURN NEW;
END;
$$;

DROP TABLE IF EXISTS vault.secret_versions;
ALTER TABLE vault.secrets DROP COLUMN IF EXISTS version;

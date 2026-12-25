-- Record each person who becomes a joint owner of a document.
CREATE OR REPLACE FUNCTION context.trg_audit_acl() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'context'
    AS $$
DECLARE
  v_table   TEXT := TG_TABLE_SCHEMA || '.' || TG_TABLE_NAME;
  v_user_id UUID := context.acting_user_id();
  v_actor   TEXT := context.acting_user();
  v_pg_role TEXT := COALESCE(NULLIF(NULLIF(pg_catalog.current_setting('role', true), 'none'), ''), session_user);
  v_app     TEXT := NULLIF(COALESCE(NULLIF(btrim(COALESCE(pg_catalog.current_setting('myctx.actor', true), '')), ''), NULLIF(btrim(COALESCE(pg_catalog.current_setting('application_name', true), '')), '')), '');
  v_reason  TEXT := NULLIF(btrim(COALESCE(pg_catalog.current_setting('myctx.reason', true), '')), '');
  v_document_id UUID := NULL;
  v_space   TEXT;
  v_old     JSONB := NULL;
  v_new     JSONB := NULL;
  v_changed TEXT[] := '{}';
BEGIN
  IF v_actor IS NULL THEN
    IF v_pg_role IN ('postgres', 'context') THEN
      v_actor := v_pg_role;
    ELSIF v_pg_role = 'myctx_mcp' AND v_user_id IS NULL THEN
      v_actor := COALESCE(v_app, 'system');
    ELSIF v_user_id IS NOT NULL THEN
      RAISE EXCEPTION 'permission denied: user account % is not active', v_user_id
        USING ERRCODE = '42501', DETAIL = 'user_disabled';
    ELSE
      RAISE EXCEPTION 'permission denied: myctx.user_id is not set'
        USING ERRCODE = '42501';
    END IF;
  END IF;

  -- Skip redundant noise from automatic creator bootstrap inside document/circle creation. Still log
  -- links removed when a member leaves, and other people who become joint owners.
  IF pg_trigger_depth() > 1
      AND NOT (TG_TABLE_NAME = 'document_circles' AND TG_OP = 'DELETE')
      AND NOT (TG_TABLE_NAME = 'document_members' AND TG_OP <> 'DELETE'
               AND to_jsonb(NEW)->>'user_id' IS DISTINCT FROM v_user_id::text) THEN
    RETURN COALESCE(NEW, OLD);
  END IF;

  IF TG_OP IN ('UPDATE', 'DELETE') THEN v_old := to_jsonb(OLD) - 'acl_ready'; END IF;
  IF TG_OP IN ('INSERT', 'UPDATE') THEN v_new := to_jsonb(NEW) - 'acl_ready'; END IF;

  IF TG_TABLE_NAME = 'circles' THEN
    v_space := COALESCE(NEW.name, OLD.name);
  ELSIF TG_TABLE_NAME = 'circle_members' THEN
    v_space := COALESCE(NEW.circle, OLD.circle);
  ELSIF TG_TABLE_NAME = 'document_members' THEN
    v_document_id := COALESCE(NEW.document_id, OLD.document_id);
    SELECT i.space INTO v_space FROM context.documents i WHERE i.id = v_document_id;
  ELSIF TG_TABLE_NAME = 'document_circles' THEN
    v_document_id := COALESCE(NEW.document_id, OLD.document_id);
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
    table_name, action, document_id, document_version, space,
    changed_by, actor_app, change_reason, changed_fields, old_data, new_data
  )
  VALUES (
    v_table, TG_OP, v_document_id, NULL, v_space,
    v_actor, v_app, v_reason, v_changed, v_old, v_new
  );

  RETURN COALESCE(NEW, OLD);
END;
$$;

-- Inviting to a circle or restoring it opens its documents to more people. Its owner may not be able
-- to open all of them, so answer only whether one has a secret.
CREATE FUNCTION context.circle_has_secret(p_circle text) RETURNS boolean
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
  SELECT context.has_scope('sharing:write') AND context.my_circle_access_any(p_circle) = 3 AND EXISTS (
    SELECT FROM context.document_circles dc
    WHERE dc.circle = p_circle
      AND (EXISTS (SELECT FROM vault.secrets s WHERE s.document_id = dc.document_id)
        OR EXISTS (SELECT FROM vault.files f WHERE f.document_id = dc.document_id AND f.is_secret)));
$$;

ALTER FUNCTION context.grant_static_roles() RENAME TO grant_roles_before_circle_has_secret;
CREATE FUNCTION context.grant_static_roles() RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    PERFORM context.grant_roles_before_circle_has_secret();
    IF to_regrole('myctx_user') IS NOT NULL THEN
        GRANT EXECUTE ON FUNCTION context.circle_has_secret(text) TO myctx_user;
    END IF;
END;
$$;
REVOKE ALL ON FUNCTION context.grant_static_roles(), context.circle_has_secret(text) FROM PUBLIC;
SELECT context.grant_static_roles();

-- Who can see earlier versions, and what is recorded.

-- Old attachment audit entries include checksums and storage references.
-- Check current file visibility even for entries predating protection.
CREATE FUNCTION context.file_history_visible(file_id uuid) RETURNS boolean
LANGUAGE plpgsql STABLE SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF context.has_scope('console:full') THEN RETURN true; END IF;
  IF NOT context.has_scope('vault:read') OR NOT has_schema_privilege(current_user,'vault','USAGE') THEN
    RETURN false;
  END IF;
  RETURN EXISTS (SELECT FROM vault.files f WHERE f.id=file_id);
END;
$$;
GRANT EXECUTE ON FUNCTION context.file_history_visible(uuid) TO myctx_user;

-- Old versions come from the audit log, which can still hold such dates.
CREATE VIEW context.document_versions WITH (security_invoker=true) AS
SELECT document_id,
  document_version AS version,
  changed_at,
  changed_by,
  actor_app,
  change_reason,
  changed_fields,
  new_data ->> 'space' AS space,
  new_data ->> 'title' AS title,
  new_data ->> 'body' AS body,
  ARRAY(SELECT jsonb_array_elements_text(COALESCE(new_data -> 'tags', '[]'::jsonb))) AS tags,
  CASE
    WHEN (new_data ->> 'starts_on')::timestamptz > '-infinity'
      AND (new_data ->> 'starts_on')::timestamptz < '9999-12-30 22:00:01+00'
    THEN (new_data ->> 'starts_on')::timestamptz
  END AS starts_on,
  CASE
    WHEN (new_data ->> 'ends_on')::timestamptz > '-infinity'
      AND (new_data ->> 'ends_on')::timestamptz < '9999-12-30 22:00:01+00'
    THEN (new_data ->> 'ends_on')::timestamptz
  END AS ends_on,
  (new_data ->> 'archived_at')::timestamptz AS archived_at,
  old_data AS changed_from
FROM context.audit_log
WHERE table_name = 'context.documents' AND action IN ('INSERT', 'UPDATE') AND new_data IS NOT NULL
  AND NOT COALESCE((new_data ->> 'redacted')::boolean, false);
GRANT SELECT ON context.document_versions TO myctx_user;

CREATE VIEW context.recent_changes WITH (security_invoker=true) AS
SELECT a.id AS audit_id,
   a.changed_at,
   a.table_name,
   a.action,
   a.document_id,
   a.document_version,
   a.space,
   COALESCE(i.title, a.new_data ->> 'title', a.old_data ->> 'title',
       CASE
           WHEN a.table_name IN ('context.users', 'mcp.user_invites', 'mcp.user_identities') THEN 'user:' || a.space
           ELSE 'circle:' || a.space
       END) AS document_title,
   a.changed_by,
   a.actor_app,
   a.change_reason,
   a.changed_fields,
   a.old_data,
   a.new_data
  FROM context.audit_log a
    LEFT JOIN context.documents i ON i.id = a.document_id
 ORDER BY a.changed_at DESC, a.id DESC;
GRANT SELECT ON context.recent_changes TO myctx_user;

-- context.audit_log
GRANT SELECT ON context.audit_log TO myctx_user;
CREATE POLICY rls_audit_log_scope_select ON context.audit_log AS RESTRICTIVE FOR SELECT
  USING (CASE
           WHEN table_name IN ('context.documents', 'context.circles', 'context.circle_members',
                               'context.document_members', 'context.document_circles', 'context.document_links')
             THEN context.has_scope('context:read')
           WHEN table_name IN ('vault.secrets', 'vault.files') THEN context.has_scope('vault:read')
           WHEN table_name IN ('context.users', 'mcp.user_invites', 'mcp.user_identities')
             THEN context.has_scope('console:full')
           ELSE false
         END);
CREATE POLICY rls_audit_log_select ON context.audit_log FOR SELECT
  USING (CASE
           WHEN table_name IN ('context.circles', 'context.circle_members')
             THEN context.my_circle_member_exists(space)
           WHEN table_name = 'context.documents'
             THEN context.my_document_access(document_id) >= 1
               AND (context.my_document_from_version(document_id) = 1
                    OR document_version > context.my_document_from_version(document_id)
                    OR document_version = context.my_document_from_version(document_id)
                      AND (old_data IS NULL OR COALESCE((old_data ->> 'redacted')::boolean, false) = true))
           WHEN table_name = 'vault.secrets'
             THEN context.my_is_enabled()
               AND has_schema_privilege(CURRENT_USER, 'vault', 'USAGE')
               AND context.my_document_access(document_id) >= 1
               AND (context.my_secret_from_version(document_id) = 1
                    OR COALESCE(document_version, 0) >= context.my_secret_from_version(document_id)
                    OR action = 'READ' AND changed_at >= context.my_document_added_at(document_id))
           WHEN table_name = 'vault.files'
             THEN context.my_is_enabled()
               AND has_schema_privilege(CURRENT_USER, 'vault', 'USAGE')
               AND context.my_document_access(document_id) >= 1
               AND (context.my_document_from_version(document_id) = 1
                    OR changed_at >= context.my_document_added_at(document_id))
           WHEN table_name IN ('context.document_members', 'context.document_circles')
             THEN context.my_document_access(document_id) >= 1
               AND (context.my_document_from_version(document_id) = 1
                    OR changed_at >= context.my_document_added_at(document_id))
           WHEN table_name = 'context.document_links'
             THEN context.my_document_access(document_id) >= 1
               AND context.my_document_access(COALESCE((new_data ->> 'to_id')::uuid, (old_data ->> 'to_id')::uuid)) >= 1
               AND (context.my_document_from_version(document_id) = 1
                    OR changed_at >= context.my_document_added_at(document_id))
               AND (context.my_document_from_version(COALESCE((new_data ->> 'to_id')::uuid, (old_data ->> 'to_id')::uuid)) = 1
                    OR changed_at >= context.my_document_added_at(COALESCE((new_data ->> 'to_id')::uuid, (old_data ->> 'to_id')::uuid)))
           WHEN table_name IN ('context.users', 'mcp.user_invites', 'mcp.user_identities')
             THEN context.my_is_enabled()
               AND COALESCE(NULLIF(new_data ->> 'user_id', ''), NULLIF(old_data ->> 'user_id', '')) = context.acting_user_id()::text
           ELSE false
         END);
CREATE POLICY secret_audit_console ON context.audit_log AS RESTRICTIVE FOR SELECT
  USING (table_name <> 'vault.secrets' OR context.has_scope('console:full'));
CREATE POLICY file_history ON context.audit_log AS RESTRICTIVE FOR SELECT
  USING (table_name <> 'vault.files'
         OR context.file_history_visible(COALESCE(new_data ->> 'file_id', old_data ->> 'file_id')::uuid));
CREATE POLICY history_start ON context.audit_log AS RESTRICTIVE FOR SELECT
  USING ((table_name NOT IN ('vault.files', 'vault.secrets', 'context.documents'))
         OR changed_at >= context.my_document_added_at(document_id));

-- Besides direct changes, record each person who becomes a joint owner of a document.
CREATE FUNCTION context.trg_audit_acl() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, context AS $$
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
CREATE TRIGGER trg_audit_circle_members AFTER INSERT OR DELETE OR UPDATE ON context.circle_members
  FOR EACH ROW EXECUTE FUNCTION context.trg_audit_acl();
CREATE TRIGGER trg_audit_circles AFTER INSERT OR UPDATE ON context.circles
  FOR EACH ROW EXECUTE FUNCTION context.trg_audit_acl();
CREATE TRIGGER trg_audit_document_circles AFTER INSERT OR DELETE OR UPDATE ON context.document_circles
  FOR EACH ROW EXECUTE FUNCTION context.trg_audit_acl();
CREATE TRIGGER trg_audit_document_members AFTER INSERT OR DELETE OR UPDATE ON context.document_members
  FOR EACH ROW EXECUTE FUNCTION context.trg_audit_acl();

CREATE FUNCTION context.trg_audit_document_links() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, context AS $$
DECLARE
  v_user_id UUID := context.acting_user_id();
  v_actor   TEXT := context.acting_user();
  v_pg_role TEXT := COALESCE(NULLIF(NULLIF(pg_catalog.current_setting('role', true), 'none'), ''), session_user);
  v_app     TEXT := NULLIF(COALESCE(NULLIF(btrim(COALESCE(pg_catalog.current_setting('myctx.actor', true), '')), ''), NULLIF(btrim(COALESCE(pg_catalog.current_setting('application_name', true), '')), '')), '');
  v_reason  TEXT := NULLIF(btrim(COALESCE(pg_catalog.current_setting('myctx.reason', true), '')), '');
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
      RAISE EXCEPTION 'permission denied: myctx.user_id is not set'
        USING ERRCODE = '42501';
    END IF;
  END IF;

  IF TG_OP = 'UPDATE' AND OLD.note IS NOT DISTINCT FROM NEW.note THEN
    RETURN NEW;
  END IF;

  SELECT i.space INTO v_space
  FROM context.documents i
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
    table_name, action, document_id, document_version, space,
    changed_by, actor_app, change_reason, changed_fields, old_data, new_data
  )
  VALUES (
    'context.document_links', TG_OP, v_from_id, NULL, v_space,
    v_actor, v_app, v_reason, v_changed, v_old, v_new
  );

  RETURN COALESCE(NEW, OLD);
END;
$$;
CREATE TRIGGER trg_audit_document_links AFTER INSERT OR DELETE OR UPDATE ON context.document_links
  FOR EACH ROW EXECUTE FUNCTION context.trg_audit_document_links();

CREATE FUNCTION context.trg_audit_documents() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, context, pg_temp AS $$
DECLARE
  v_internal CONSTANT TEXT[] := ARRAY['id', 'search_aliases', 'search_tsv', 'search_text', 'updated_at', 'updated_by', 'created_at', 'created_by', 'version', 'acl_ready'];
  v_user_id  UUID := context.acting_user_id();
  v_actor    TEXT := context.acting_user();
  v_pg_role  TEXT := COALESCE(NULLIF(NULLIF(pg_catalog.current_setting('role', true), 'none'), ''), session_user);
  v_app      TEXT := NULLIF(COALESCE(NULLIF(btrim(COALESCE(pg_catalog.current_setting('myctx.actor', true), '')), ''), NULLIF(btrim(COALESCE(pg_catalog.current_setting('application_name', true), '')), '')), '');
  v_reason   TEXT := NULLIF(btrim(COALESCE(pg_catalog.current_setting('myctx.reason', true), '')), '');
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
      RAISE EXCEPTION 'permission denied: myctx.user_id is not set'
        USING ERRCODE = '42501';
    END IF;
  END IF;

  IF TG_OP = 'INSERT' THEN
    v_new := to_jsonb(NEW) - v_internal;
    INSERT INTO context.audit_log (table_name, action, document_id, document_version, space, changed_by, actor_app, change_reason, changed_fields, old_data, new_data)
    VALUES ('context.documents', 'INSERT', NEW.id, NEW.version, NEW.space, v_actor, v_app, v_reason,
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

    INSERT INTO context.audit_log (table_name, action, document_id, document_version, space, changed_by, actor_app, change_reason, changed_fields, old_data, new_data)
    VALUES ('context.documents', 'UPDATE', NEW.id, NEW.version, v_space, v_actor, v_app, v_reason, v_changed, v_old_diff, v_new);
    RETURN NEW;
  END IF;

  INSERT INTO context.audit_log (table_name, action, document_id, document_version, space, changed_by, actor_app, change_reason, changed_fields, old_data, new_data)
  VALUES ('context.documents', 'DELETE', OLD.id, OLD.version, OLD.space, v_actor, v_app, v_reason, '{}', to_jsonb(OLD) - v_internal, NULL);
  RETURN OLD;
END;
$$;
CREATE TRIGGER trg_audit_documents AFTER INSERT OR DELETE OR UPDATE ON context.documents
  FOR EACH ROW EXECUTE FUNCTION context.trg_audit_documents();

CREATE FUNCTION context.trg_audit_users() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, context AS $$
DECLARE
  v_user_id UUID := context.acting_user_id();
  v_actor   TEXT := context.acting_user();
  v_pg_role TEXT := COALESCE(NULLIF(NULLIF(pg_catalog.current_setting('role', true), 'none'), ''), session_user);
  v_app     TEXT := NULLIF(COALESCE(NULLIF(btrim(COALESCE(pg_catalog.current_setting('myctx.actor', true), '')), ''), NULLIF(btrim(COALESCE(pg_catalog.current_setting('application_name', true), '')), '')), '');
  v_reason  TEXT := NULLIF(btrim(COALESCE(pg_catalog.current_setting('myctx.reason', true), '')), '');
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
    table_name, action, document_id, document_version, space,
    changed_by, actor_app, change_reason, changed_fields, old_data, new_data
  )
  VALUES (
    'context.users', TG_OP, NULL, NULL, NEW.username,
    v_actor, v_app, v_reason, v_changed, v_old, v_new
  );

  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_audit_users AFTER INSERT OR UPDATE ON context.users
  FOR EACH ROW EXECUTE FUNCTION context.trg_audit_users();

CREATE FUNCTION context.trg_audit_vault() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, context, vault AS $$
DECLARE
  v_table   TEXT := TG_TABLE_SCHEMA || '.' || TG_TABLE_NAME;
  v_user_id UUID := context.acting_user_id();
  v_actor   TEXT := context.acting_user();
  v_pg_role TEXT := COALESCE(NULLIF(NULLIF(pg_catalog.current_setting('role', true), 'none'), ''), session_user);
  v_app     TEXT := NULLIF(COALESCE(NULLIF(btrim(COALESCE(pg_catalog.current_setting('myctx.actor', true), '')), ''), NULLIF(btrim(COALESCE(pg_catalog.current_setting('application_name', true), '')), '')), '');
  v_reason  TEXT := NULLIF(btrim(COALESCE(pg_catalog.current_setting('myctx.reason', true), '')), '');
  v_document_id UUID := COALESCE(NEW.document_id, OLD.document_id);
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
      RAISE EXCEPTION 'permission denied: myctx.user_id is not set'
        USING ERRCODE = '42501';
    END IF;
  END IF;

  SELECT i.space INTO v_space FROM context.documents i WHERE i.id = v_document_id;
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
      v_old := (to_jsonb(OLD) - ARRAY['data', 'document_id', 'created_by', 'created_at', 'id']) || jsonb_build_object('file_id', OLD.id);
    END IF;
    IF TG_OP IN ('INSERT', 'UPDATE') THEN
      v_new := (to_jsonb(NEW) - ARRAY['data', 'document_id', 'created_by', 'created_at', 'id']) || jsonb_build_object('file_id', NEW.id);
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
    table_name, action, document_id, document_version, space, changed_by, actor_app, change_reason, changed_fields, old_data, new_data
  )
  VALUES (
    v_table, TG_OP, v_document_id, v_ver, v_space, v_actor, v_app, v_reason, v_changed, v_old, v_new
  );

  IF TG_TABLE_NAME = 'secrets' AND TG_OP IN ('INSERT', 'UPDATE') THEN
    INSERT INTO vault.secret_versions (
      document_id, version, space, data, changed_fields, changed_at, changed_by, actor_app, change_reason
    )
    VALUES (
      v_document_id, v_ver, v_space, NEW.data, v_changed, NEW.updated_at, v_actor, v_app, v_reason
    );
  END IF;

  RETURN COALESCE(NEW, OLD);
END;
$$;
CREATE TRIGGER trg_audit_vault_files AFTER INSERT OR DELETE OR UPDATE ON vault.files
  FOR EACH ROW EXECUTE FUNCTION context.trg_audit_vault();
CREATE TRIGGER trg_audit_vault_secrets AFTER INSERT OR DELETE OR UPDATE ON vault.secrets
  FOR EACH ROW EXECUTE FUNCTION context.trg_audit_vault();

-- Membership, sharing and edits can happen in the same transaction. now()
-- is identical across those events. Use their actual order for new records.
CREATE FUNCTION context.stamp_history_start() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF TG_TABLE_NAME='circle_members' THEN
    NEW.joined_at := clock_timestamp();
  ELSIF pg_trigger_depth() = 2 AND
      (TG_TABLE_NAME = 'document_circles' OR NEW.from_version=1) THEN
    -- Initial ACLs and space moves are issued after logging their own
    -- snapshot. Include that event without including earlier edits.
    SELECT max(changed_at) INTO NEW.added_at FROM context.audit_log
      WHERE document_id=NEW.document_id AND table_name='context.documents'
        AND document_version=NEW.from_version
        AND (action='INSERT' OR (old_data->>'redacted')='true')
        AND xmin = pg_current_xact_id()::xid;
    NEW.added_at := coalesce(NEW.added_at,clock_timestamp());
  ELSE
    NEW.added_at := clock_timestamp();
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER version_history_start BEFORE INSERT ON context.circle_members
  FOR EACH ROW EXECUTE FUNCTION context.stamp_history_start();
CREATE TRIGGER version_history_start BEFORE INSERT ON context.document_circles
  FOR EACH ROW EXECUTE FUNCTION context.stamp_history_start();
CREATE TRIGGER version_history_start BEFORE INSERT ON context.document_members
  FOR EACH ROW EXECUTE FUNCTION context.stamp_history_start();

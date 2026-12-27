-- Who can see earlier versions, and what is recorded.

-- The versions of a record that the caller can see, with who made each one and why.
CREATE VIEW context.record_history WITH (security_invoker = true) AS
SELECT
  v.record_id,
  v.kind,
  v.id AS version_id,
  v.version,
  v.created_at AS changed_at,
  context.person_name(v.created_by) AS changed_by,
  v.actor_app,
  v.change_reason,
  a.changed_fields,
  v.title,
  v.body,
  v.tags,
  v.starts_on,
  v.ends_on,
  v.checksum,
  v.external_uri,
  v.mime_type,
  v.size_bytes,
  v.replaced_at
FROM context.record_versions v
LEFT JOIN LATERAL (
  SELECT l.changed_fields FROM context.audit_log l
  WHERE l.version_id = v.id AND l.action IN ('INSERT', 'UPDATE')
  ORDER BY l.id LIMIT 1
) a ON true
WHERE v.purge_at IS null;
GRANT SELECT ON context.record_history TO myctx_user;

CREATE VIEW context.recent_changes WITH (security_invoker = true) AS
SELECT
  a.id AS audit_id,
  a.changed_at,
  a.table_name,
  a.action,
  a.record_id,
  a.revision,
  a.version_id,
  a.space,
  COALESCE(
    i.title, a.new_data ->> 'title', a.old_data ->> 'title',
    CASE
      WHEN a.table_name IN ('context.users', 'mcp.user_invites', 'mcp.user_identities') THEN 'user:' || a.space
      ELSE 'circle:' || a.space
    END
  ) AS record_title,
  context.person_name(a.changed_by) AS changed_by,
  a.actor_app,
  COALESCE(a.change_reason, v.change_reason) AS change_reason,
  a.changed_fields,
  a.old_data,
  a.new_data
FROM context.audit_log a
LEFT JOIN context.records i ON i.id = a.record_id
LEFT JOIN context.record_versions v ON v.id = a.version_id
ORDER BY a.changed_at DESC, a.id DESC;
GRANT SELECT ON context.recent_changes TO myctx_user;

-- context.audit_log
GRANT SELECT ON context.audit_log TO myctx_user;
-- The log of a record belongs to the text, because a reason can hold something private. People see what
-- happened since they got access. Only owners see who else opened it, and only in the console.
CREATE POLICY read ON context.audit_log FOR SELECT
USING (CASE
  WHEN table_name IN ('context.circles', 'context.circle_members')
    THEN (SELECT context.has_scope('context:read')) AND context.my_circle_member_exists(space)
  WHEN table_name IN ('context.users', 'mcp.user_invites', 'mcp.user_identities')
    THEN
      (SELECT context.is_console())
      AND COALESCE(NULLIF(new_data ->> 'user_id', ''), NULLIF(old_data ->> 'user_id', ''))
      = context.acting_user_id()::text
  ELSE
    context.may_read(record_id)
    AND changed_at >= context.my_record_added_at(record_id)
    AND (
      action <> 'READ' OR (SELECT context.is_console())
      AND (changed_by = context.acting_user_id() OR context.my_record_access(record_id) = 3)
    )
    AND (
      table_name NOT IN ('context.document_links', 'context.record_links')
      OR context.my_record_access(COALESCE(new_data ->> 'to_id', old_data ->> 'to_id')::uuid) >= 1
      AND changed_at >= context.my_record_added_at(COALESCE(new_data ->> 'to_id', old_data ->> 'to_id')::uuid)
    )
END);

-- Write an entry about a record. p_version is the version that the change made. It has the reason of the
-- save, so the entry has none, and the reason goes away with the version.
CREATE FUNCTION context.log_change(
  p_record_id uuid,
  p_action text,
  p_changed text[],
  p_version uuid DEFAULT null,
  p_old jsonb DEFAULT null,
  p_new jsonb DEFAULT null
) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  INSERT INTO context.audit_log (
    table_name, action, record_id, revision, version_id, space, changed_by, actor_app, change_reason, changed_fields, old_data, new_data
  )
  SELECT 'context.records', p_action, r.id, r.revision, p_version, r.space, context.acting_person(), context.acting_app(),
    CASE WHEN p_version IS NULL THEN nullif(btrim(current_setting('myctx.reason', true)), '') END, p_changed, p_old, p_new
  FROM context.records r WHERE r.id = p_record_id
$$;

-- The functions that save a text or contents write their own entry. This one is for everything else, and
-- names the only values that may be in the log.
CREATE FUNCTION context.trg_audit_records() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  v_changed text[];
  v_old jsonb;
  v_new jsonb;
BEGIN
  SELECT array_agg(o.key ORDER BY o.key), jsonb_object_agg(o.key, o.value), jsonb_object_agg(o.key, to_jsonb(NEW) -> o.key)
    INTO v_changed, v_old, v_new
    FROM jsonb_each(to_jsonb(OLD)) o
    WHERE o.key IN ('space', 'external_key', 'sensitive', 'archived_at', 'deleted_at', 'purge_at')
      AND o.value IS DISTINCT FROM to_jsonb(NEW) -> o.key;
  IF v_changed IS NOT NULL THEN
    PERFORM context.log_change(NEW.id, 'UPDATE', v_changed, NULL, v_old, v_new);
  END IF;
  RETURN NULL;
END;
$$;
CREATE TRIGGER trg_audit_records AFTER UPDATE ON context.records
FOR EACH ROW EXECUTE FUNCTION context.trg_audit_records();

-- Besides direct changes, record each person who becomes a joint owner of a document.
CREATE FUNCTION context.trg_audit_acl() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, context AS $$
DECLARE
  v_table   TEXT := TG_TABLE_SCHEMA || '.' || TG_TABLE_NAME;
  v_user_id UUID := context.acting_user_id();
  v_actor   UUID := context.acting_person(true);
  v_app     TEXT := NULLIF(COALESCE(NULLIF(btrim(COALESCE(pg_catalog.current_setting('myctx.actor', true), '')), ''), NULLIF(btrim(COALESCE(pg_catalog.current_setting('application_name', true), '')), '')), '');
  v_reason  TEXT := NULLIF(btrim(COALESCE(pg_catalog.current_setting('myctx.reason', true), '')), '');
  v_record_id UUID := NULL;
  v_space   TEXT;
  v_old     JSONB := NULL;
  v_new     JSONB := NULL;
  v_changed TEXT[] := '{}';
BEGIN
  -- Skip redundant noise from automatic creator bootstrap inside document/circle creation. Still log
  -- links removed when a member leaves, and other people who become joint owners.
  IF pg_trigger_depth() > 1
      AND NOT (TG_TABLE_NAME = 'record_circles' AND TG_OP = 'DELETE')
      AND NOT (TG_TABLE_NAME = 'record_members' AND TG_OP <> 'DELETE'
               AND to_jsonb(NEW)->>'user_id' IS DISTINCT FROM v_user_id::text) THEN
    RETURN COALESCE(NEW, OLD);
  END IF;

  IF TG_OP IN ('UPDATE', 'DELETE') THEN v_old := to_jsonb(OLD); END IF;
  IF TG_OP IN ('INSERT', 'UPDATE') THEN v_new := to_jsonb(NEW); END IF;

  IF TG_TABLE_NAME = 'circles' THEN
    v_space := COALESCE(NEW.name, OLD.name);
  ELSIF TG_TABLE_NAME = 'circle_members' THEN
    v_space := COALESCE(NEW.circle, OLD.circle);
  ELSIF TG_TABLE_NAME = 'record_members' THEN
    v_record_id := COALESCE(NEW.record_id, OLD.record_id);
    SELECT i.space INTO v_space FROM context.records i WHERE i.id = v_record_id;
  ELSIF TG_TABLE_NAME = 'record_circles' THEN
    v_record_id := COALESCE(NEW.record_id, OLD.record_id);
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
    table_name, action, record_id, revision, space,
    changed_by, actor_app, change_reason, changed_fields, old_data, new_data
  )
  VALUES (
    v_table, TG_OP, v_record_id, NULL, v_space,
    v_actor, v_app, v_reason, v_changed, v_old, v_new
  );

  RETURN COALESCE(NEW, OLD);
END;
$$;
CREATE TRIGGER trg_audit_circle_members AFTER INSERT OR DELETE OR UPDATE ON context.circle_members
FOR EACH ROW EXECUTE FUNCTION context.trg_audit_acl();
CREATE TRIGGER trg_audit_circles AFTER INSERT OR UPDATE ON context.circles
FOR EACH ROW EXECUTE FUNCTION context.trg_audit_acl();
CREATE TRIGGER trg_audit_record_circles AFTER INSERT OR DELETE OR UPDATE ON context.record_circles
FOR EACH ROW EXECUTE FUNCTION context.trg_audit_acl();
CREATE TRIGGER trg_audit_record_members AFTER INSERT OR DELETE OR UPDATE ON context.record_members
FOR EACH ROW EXECUTE FUNCTION context.trg_audit_acl();

CREATE FUNCTION context.trg_audit_record_links() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, context AS $$
DECLARE
  v_actor   UUID := context.acting_person();
  v_app     TEXT := NULLIF(COALESCE(NULLIF(btrim(COALESCE(pg_catalog.current_setting('myctx.actor', true), '')), ''), NULLIF(btrim(COALESCE(pg_catalog.current_setting('application_name', true), '')), '')), '');
  v_reason  TEXT := NULLIF(btrim(COALESCE(pg_catalog.current_setting('myctx.reason', true), '')), '');
  v_from_id UUID := COALESCE(NEW.from_id, OLD.from_id);
  v_space   TEXT;
  v_old     JSONB := NULL;
  v_new     JSONB := NULL;
  v_changed TEXT[];
BEGIN
  IF TG_OP = 'UPDATE' AND OLD.note IS NOT DISTINCT FROM NEW.note THEN
    RETURN NEW;
  END IF;

  SELECT i.space INTO v_space
  FROM context.records i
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
    table_name, action, record_id, revision, space,
    changed_by, actor_app, change_reason, changed_fields, old_data, new_data
  )
  VALUES (
    'context.record_links', TG_OP, v_from_id, NULL, v_space,
    v_actor, v_app, v_reason, v_changed, v_old, v_new
  );

  RETURN COALESCE(NEW, OLD);
END;
$$;
CREATE TRIGGER trg_audit_record_links AFTER INSERT OR DELETE OR UPDATE ON context.record_links
FOR EACH ROW EXECUTE FUNCTION context.trg_audit_record_links();

CREATE FUNCTION context.trg_audit_users() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, context AS $$
DECLARE
  v_user_id UUID := context.acting_user_id();
  v_actor   UUID;
  v_app     TEXT := NULLIF(COALESCE(NULLIF(btrim(COALESCE(pg_catalog.current_setting('myctx.actor', true), '')), ''), NULLIF(btrim(COALESCE(pg_catalog.current_setting('application_name', true), '')), '')), '');
  v_reason  TEXT := NULLIF(btrim(COALESCE(pg_catalog.current_setting('myctx.reason', true), '')), '');
  v_old_raw JSONB;
  v_old     JSONB := NULL;
  v_new     JSONB;
  v_changed TEXT[] := '{}';
BEGIN
  -- Someone who closes their own account is no longer an active person here.
  v_actor := CASE
    WHEN TG_OP = 'UPDATE' AND OLD.enabled AND NOT NEW.enabled AND OLD.id = v_user_id THEN OLD.id
    ELSE context.acting_person(true)
  END;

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
    table_name, action, record_id, revision, space,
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

-- Membership, sharing and edits can happen in the same transaction. now()
-- is identical across those events. Use their actual order for new records.
CREATE FUNCTION context.stamp_history_start() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF TG_TABLE_NAME='circle_members' THEN
    NEW.joined_at := clock_timestamp();
  ELSIF TG_TABLE_NAME = 'record_circles' AND pg_trigger_depth() = 2 THEN
    -- A move is logged before it shares the record with the new circle. Include that entry, but no
    -- earlier one.
    SELECT max(changed_at) INTO NEW.added_at FROM context.audit_log
      WHERE record_id = NEW.record_id AND 'space' = ANY(changed_fields) AND xmin = pg_current_xact_id()::xid;
    NEW.added_at := coalesce(NEW.added_at,clock_timestamp());
  ELSE
    NEW.added_at := clock_timestamp();
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER version_history_start BEFORE INSERT ON context.circle_members
FOR EACH ROW EXECUTE FUNCTION context.stamp_history_start();
CREATE TRIGGER version_history_start BEFORE INSERT ON context.record_circles
FOR EACH ROW EXECUTE FUNCTION context.stamp_history_start();
CREATE TRIGGER version_history_start BEFORE INSERT ON context.record_members
FOR EACH ROW EXECUTE FUNCTION context.stamp_history_start();

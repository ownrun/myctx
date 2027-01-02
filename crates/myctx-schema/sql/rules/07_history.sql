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
  v.sealed,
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
  SELECT l.changed_fields
  FROM context.audit_log l
  WHERE
    l.version_id = v.id AND l.action IN ('INSERT', 'UPDATE')
    -- The policy of the log says this too, but not for context.approved_history.
    AND l.changed_at >= context.my_record_added_at(v.record_id)
  ORDER BY l.id LIMIT 1
) a ON true
WHERE v.purge_at IS null;
GRANT SELECT ON context.record_history TO myctx_request;

-- context.audit_log
-- Not the columns about assistants. Only context.assistant_actions reads those, for the person whose assistant it is.
GRANT SELECT (
  id, changed_at, table_name, action, record_id, revision, version_id, space, changed_by, actor_app, change_reason,
  changed_fields, old_data, new_data
) ON context.audit_log TO myctx_request;
-- The log of a record belongs to the text, because a reason can hold something private. People see what
-- happened since they got access. Only owners see who else opened it and that contents are missing, and only in the
-- console: the entry can name a version that others cannot see.
CREATE POLICY read ON context.audit_log FOR SELECT
USING (CASE
  WHEN table_name IN ('context.circles', 'context.circle_members')
    THEN
      (SELECT context.has_scope('context:read')) AND context.my_circle_member_exists(space)
      AND context.agent_allows_circle(space)
  WHEN table_name IN ('context.users', 'mcp.user_invites', 'mcp.user_identities')
    THEN
      (SELECT context.is_console())
      AND COALESCE(NULLIF(new_data ->> 'user_id', ''), NULLIF(old_data ->> 'user_id', ''))
      = context.acting_user_id()::text
  ELSE
    context.may_read(record_id)
    AND changed_at >= context.my_record_added_at(record_id)
    AND (
      action NOT IN ('READ', 'MISSING') OR (SELECT context.is_console())
      AND (changed_by = context.acting_user_id() OR context.my_record_access(record_id) = 3)
    )
    AND (
      table_name NOT IN ('context.document_circles', 'context.record_circles') OR context.agent_allows_circle(space)
    )
    AND (
      table_name NOT IN ('context.document_links', 'context.record_links')
      OR context.may_read(COALESCE(new_data ->> 'to_id', old_data ->> 'to_id')::uuid)
      AND changed_at >= context.my_record_added_at(COALESCE(new_data ->> 'to_id', old_data ->> 'to_id')::uuid)
    )
END);

-- Write an entry about a record. p_version is the version that the change made. It has the reason of the
-- save, so the entry has none, and the reason goes away with the version. For READ and MISSING it is the version
-- that was opened or whose contents are missing.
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

-- Besides direct changes, record each person who becomes a joint owner of a record.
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
  -- Skip redundant noise from automatic creator bootstrap inside record/circle creation. Still log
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
  ELSE
    -- Nothing is found, and logged, if the record is being removed for good.
    v_record_id := COALESCE(NEW.record_id, OLD.record_id);
    SELECT i.space INTO v_space FROM context.records i WHERE i.id = v_record_id;
  END IF;
  IF TG_TABLE_NAME = 'record_circles' AND v_space IS NOT NULL THEN
    v_space := COALESCE(NEW.circle, OLD.circle);
    -- A record that moves to another space also leaves its circle here, but one of its owners is still in that.
    IF pg_trigger_depth() > 1 AND TG_OP = 'DELETE' AND v_reason IS NULL AND NOT EXISTS (
      SELECT FROM context.record_members m JOIN context.circle_members c ON c.user_id = m.user_id
      WHERE m.record_id = v_record_id AND m.role = 'owner' AND c.circle = v_space
    ) THEN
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

-- What a note says is not in the log, like every other text.
CREATE FUNCTION context.trg_audit_record_links() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  l       context.record_links := COALESCE(NEW, OLD);
  v_link  jsonb := jsonb_build_object('to_id', l.to_id, 'relation', l.relation);
BEGIN
  IF TG_OP = 'UPDATE' AND NEW.note = OLD.note THEN RETURN NULL; END IF;
  -- Nothing to tell if one of the records is being removed for good.
  INSERT INTO context.audit_log (
    table_name, action, record_id, space, changed_by, actor_app, change_reason, changed_fields, old_data, new_data
  )
  SELECT 'context.record_links', TG_OP, f.id, f.space, context.acting_person(), context.acting_app(),
    nullif(btrim(current_setting('myctx.reason', true)), ''),
    CASE TG_OP WHEN 'UPDATE' THEN '{note}' ELSE '{note,relation,to_id}' END::text[],
    CASE WHEN TG_OP <> 'INSERT' THEN v_link END, CASE WHEN TG_OP <> 'DELETE' THEN v_link END
  FROM context.records f, context.records t WHERE f.id = l.from_id AND t.id = l.to_id;
  RETURN NULL;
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

-- Say in each entry which assistant made the change, in which call, what it did, and if the person allowed it with a
-- click. This is the only place that does, so it looks at what changed and not at the name of a tool. It runs for each
-- entry of a bulk change, so it asks no table. A call is one transaction, and its ID is made here.
-- A value that cannot be right never stops the change: then the entry only does not say who asked.
CREATE FUNCTION context.trg_audit_call() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  own     text := nullif(current_setting('myctx.agent_id', true), '');
  agent   text := coalesce(own, current_setting('myctx.asked_by', true));
  call    text := coalesce(current_setting('myctx.call', true), '');
  is_gone boolean := NEW.action = 'DELETE';
BEGIN
  IF NOT pg_input_is_valid(agent, 'context.agent_id') THEN RETURN NEW; END IF;
  IF NOT pg_input_is_valid(call, 'uuid') THEN
    call := uuidv7()::text;
    PERFORM set_config('myctx.call', call, true);
  END IF;
  NEW.agent_id := agent;
  NEW.call_id := call::uuid;
  NEW.allowed := own IS NULL;
  NEW.call_action := CASE
    WHEN NEW.table_name = 'ingest.email_triage' THEN CASE WHEN is_gone THEN 'undismiss' ELSE 'dismiss' END
    WHEN NEW.table_name = 'ingest.file_changes' THEN NEW.new_data ->> 'action'
    WHEN NEW.table_name = 'ingest.mail_changes' THEN concat(NEW.new_data ->> 'action', '_mail')
    -- This trigger, and at most the one that writes the entry. Anything deeper followed from another change.
    WHEN pg_trigger_depth() > 2 THEN NULL
    WHEN NEW.table_name = 'context.records' THEN CASE
      WHEN NEW.action = 'INSERT' THEN 'create'
      WHEN NEW.version_id IS NOT NULL THEN
        CASE current_setting('myctx.restored', true) WHEN concat_ws(' ', NEW.record_id, NEW.revision) THEN 'restore_version' ELSE 'update' END
      WHEN 'purge_at' = ANY(NEW.changed_fields) THEN CASE WHEN NEW.new_data ->> 'purge_at' IS NULL THEN 'restore' ELSE 'delete' END
      WHEN 'archived_at' = ANY(NEW.changed_fields) THEN CASE WHEN NEW.new_data ->> 'archived_at' IS NULL THEN 'restore' ELSE 'archive' END
      WHEN 'sensitive' = ANY(NEW.changed_fields) THEN CASE NEW.new_data ->> 'sensitive' WHEN 'true' THEN 'mark_sensitive' ELSE 'mark_ordinary' END
      WHEN 'space' = ANY(NEW.changed_fields) THEN 'move'
      WHEN NEW.changed_fields <> '{external_key}' THEN 'update' END
    WHEN NEW.table_name = 'context.record_links' THEN CASE WHEN is_gone THEN 'unlink' ELSE 'link' END
    WHEN NEW.table_name = 'context.circles' THEN CASE
      WHEN NEW.action = 'INSERT' THEN 'create'
      WHEN 'archived_at' = ANY(NEW.changed_fields) THEN CASE WHEN NEW.new_data ->> 'archived_at' IS NULL THEN 'restore' ELSE 'archive' END
      ELSE 'update' END
    WHEN NEW.table_name IN ('context.record_members', 'context.record_circles', 'context.circle_members') THEN CASE
      WHEN NEW.action = 'UPDATE' THEN 'set_role'
      WHEN is_gone AND NEW.old_data ->> 'user_id' = NEW.changed_by::text THEN 'leave'
      WHEN NEW.table_name = 'context.circle_members' THEN CASE WHEN is_gone THEN 'remove_member' ELSE 'add_member' END
      WHEN is_gone THEN 'unshare' ELSE 'share' END
  END;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_audit_call BEFORE INSERT ON context.audit_log
FOR EACH ROW WHEN (
  new.action <> 'READ'
  AND CONCAT(CURRENT_SETTING('myctx.agent_id', true), CURRENT_SETTING('myctx.asked_by', true)) <> ''
) EXECUTE FUNCTION context.trg_audit_call();

-- A record in the list below. It has no title if the person can neither find it nor see it in the trash. An archived
-- one has the revision with which it can come back, but only as long as nobody changed it after that. If the change was
-- about one earlier version, in_trash says if the person sees that one in the trash.
CREATE FUNCTION context._action_record(
  p_id uuid, p_archived integer DEFAULT null, p_version integer DEFAULT null
) RETURNS jsonb
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT jsonb_build_object('id', r.id, 'kind', r.kind, 'title', CASE WHEN a.role >= 1 OR a.trash THEN r.title END, 'version', p_version,
    'in_trash', CASE WHEN p_version IS NULL THEN a.trash ELSE a.role = 3 AND EXISTS (
      SELECT FROM context.record_versions v WHERE v.record_id = r.id AND v.version = p_version
        AND v.purge_at > clock_timestamp() AND v.replaced_at > context.my_record_added_at(r.id)) END,
    'restore_revision', CASE WHEN a.role = 3 AND r.archived_at IS NOT NULL AND r.revision = p_archived THEN r.revision END)
  FROM context.records r
  CROSS JOIN LATERAL (SELECT context.my_record_access(r.id) AS role, context.may_see_trash(r.id) AS trash) a
  WHERE r.id = p_id
$$;

-- What the assistants of the person changed, for the person in the console. The latest call is first. p_before is the
-- last call of the page before. Everybody else gets nothing, and no error that would say more. The entries stay as long
-- as the log: they go when the record is removed for good.
--   records, circle, member, other: what and whom it was about. other is the second record of a link.
--   was, became: the role or space before and after. For several records only the one after. For mails, became is the
--     name of the account.
--   item_count, feed_account: how many items were skipped or shown again and which feed can still show them.
--   effects: what followed from the change, or came with it, such as new owners or a link. Not if the person
--     can neither find a record of it nor see it in the trash: it may be one that they never saw.
-- shortcut: with p_agent or p_access_only it reads the newer entries of the person until the page is full. Add an index
-- if that gets slow.
CREATE FUNCTION context.assistant_actions(
  p_agent text DEFAULT null, p_access_only boolean DEFAULT false, p_before uuid DEFAULT null,
  p_limit integer DEFAULT 50
) RETURNS TABLE (
  call_id uuid, changed_at timestamptz, agent_id text, agent_name text, action text, allowed boolean, reason text,
  records jsonb, circle text, member text, other jsonb, relation text, was text, became text, changed text[],
  effects jsonb, item_count bigint, feed_account uuid
)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  WITH calls AS MATERIALIZED (
    SELECT l.call_id, nullif(count(*) FILTER (WHERE l.table_name = 'ingest.email_triage'), 0) AS item_count
    FROM context.audit_log l
    WHERE l.changed_by = (SELECT context.acting_user_id() WHERE context.is_console())
      AND l.call_id < coalesce(p_before, 'ffffffff-ffff-ffff-ffff-ffffffffffff') AND l.call_action IS NOT NULL
      AND (p_agent IS NULL OR l.agent_id = p_agent)
      AND (NOT p_access_only OR l.table_name IN ('context.circles', 'context.circle_members')
        OR l.call_action IN ('move', 'share', 'unshare', 'set_role', 'leave', 'restore', 'mark_sensitive', 'mark_ordinary')
        OR l.call_action = 'create' AND EXISTS (SELECT FROM context.circles c WHERE c.name = l.space))
    GROUP BY l.call_id ORDER BY l.call_id DESC LIMIT least(p_limit, 100)
  )
  SELECT f.call_id, f.changed_at, f.agent_id,
    coalesce(g.custom_name, g.default_name, CASE WHEN g.agent_id IS NOT NULL THEN 'Unidentified apps' END), f.call_action, f.allowed,
    -- After a click the log also says who asked.
    nullif(CASE WHEN f.allowed AND starts_with(why.reason, why.asked) THEN ltrim(substr(why.reason, length(why.asked) + 1), ': ')
      ELSE why.reason END, ''),
    main.records, CASE WHEN f.table_name IN ('context.circles', 'context.circle_members', 'context.record_circles') THEN f.space END,
    nullif(context.person_name((v.data ->> 'user_id')::uuid), ''),
    context._action_record((v.data ->> 'to_id')::uuid), v.data ->> 'relation',
    CASE WHEN main.records_count <= 1 THEN f.old_data ->> v.field END,
    CASE WHEN f.call_action = 'create' AND f.record_id IS NOT NULL THEN f.space ELSE f.new_data ->> v.field END,
    main.changed, also.effects, c.item_count,
    CASE WHEN f.table_name = 'ingest.email_triage' THEN (
      SELECT a.id FROM ingest.connected_accounts a WHERE a.id = (f.new_data ->> 'account_id')::uuid AND a.owner_user_id = f.changed_by AND a.enabled) END
  FROM calls c
  CROSS JOIN LATERAL (
    SELECT l.* FROM context.audit_log l
    WHERE l.changed_by = context.acting_user_id() AND l.call_id = c.call_id AND l.call_action IS NOT NULL ORDER BY l.id LIMIT 1) f
  LEFT JOIN context.agents g ON g.user_id = f.changed_by AND g.agent_id = f.agent_id
  LEFT JOIN context.record_versions saved ON saved.id = f.version_id
  CROSS JOIN LATERAL (
    SELECT coalesce(saved.change_reason, f.change_reason)::text AS reason,
      'Asked by ' || coalesce(g.default_name, 'an unidentified app') AS asked) why
  CROSS JOIN LATERAL (
    SELECT coalesce(f.new_data, f.old_data) AS data, CASE f.table_name
      WHEN 'context.records' THEN 'space' WHEN 'context.record_circles' THEN 'access'
      WHEN 'context.record_members' THEN 'role' WHEN 'context.circle_members' THEN 'role'
      WHEN 'ingest.mail_changes' THEN 'account' WHEN 'ingest.file_changes' THEN 'account'
      WHEN 'ingest.email_triage' THEN 'account' END AS field) v
  CROSS JOIN LATERAL (
    SELECT coalesce(jsonb_agg(context._action_record(x.record_id, x.archived, x.version) ORDER BY x.first) FILTER (WHERE x.record_id IS NOT NULL), '[]') AS records,
      count(x.record_id) AS records_count, (
        SELECT array_agg(DISTINCT d.field) FROM context.audit_log l CROSS JOIN unnest(l.changed_fields) d (field)
        WHERE f.call_action IN ('update', 'link') AND l.action = 'UPDATE' AND l.changed_by = f.changed_by AND l.call_id = f.call_id AND l.call_action = f.call_action) AS changed
    FROM (
      SELECT l.record_id, (l.new_data ->> 'version')::integer AS version, min(l.id) AS first,
        max(l.revision) FILTER (WHERE f.call_action = 'archive') AS archived
      FROM context.audit_log l
      WHERE l.changed_by = f.changed_by AND l.call_id = f.call_id AND l.call_action = f.call_action GROUP BY 1, 2
    ) x
  ) main
  CROSS JOIN LATERAL (
    SELECT coalesce(jsonb_agg(jsonb_build_object('action', e.action, 'member', nullif(context.person_name(e.member), ''),
      'circle', e.circle, 'became', e.became, 'other', e.other, 'relation', e.relation, 'records', e.records) ORDER BY e.first), '[]') AS effects
    FROM (
      SELECT x.action, x.member, x.circle, x.became, r.other, x.relation, min(x.id) AS first, jsonb_agg(r.record ORDER BY x.id) AS records
      FROM (
        SELECT l.id, l.record_id, coalesce(l.call_action, CASE l.table_name
            WHEN 'context.record_members' THEN 'share' WHEN 'context.record_circles' THEN 'unshare'
            WHEN 'context.records' THEN CASE WHEN 'space' = ANY(l.changed_fields) THEN 'move' END END) AS action,
          (coalesce(l.new_data, l.old_data) ->> 'user_id')::uuid AS member,
          CASE l.table_name WHEN 'context.record_circles' THEN l.space END AS circle,
          coalesce(l.new_data ->> 'role', l.new_data ->> 'access', l.new_data ->> 'space') AS became,
          (coalesce(l.new_data, l.old_data) ->> 'to_id')::uuid AS other_id, coalesce(l.new_data, l.old_data) ->> 'relation' AS relation,
          (l.new_data ->> 'version')::integer AS version
        FROM context.audit_log l
        WHERE l.changed_by = f.changed_by AND l.call_id = f.call_id AND l.record_id IS NOT NULL
          AND l.call_action IS DISTINCT FROM f.call_action
      ) x
      CROSS JOIN LATERAL (
        SELECT context._action_record(x.record_id, p_version => x.version) AS record, context._action_record(x.other_id) AS other) r
      -- A record that moves leaves the circle that it came from.
      WHERE x.action IS NOT NULL AND r.record ->> 'title' IS NOT NULL AND (x.other_id IS NULL OR r.other ->> 'title' IS NOT NULL)
        AND NOT (f.call_action = 'move' AND x.action = 'unshare')
      GROUP BY x.action, x.member, x.circle, x.became, r.other, x.relation
    ) e
  ) also
  ORDER BY f.call_id DESC
$$;
GRANT EXECUTE ON FUNCTION context.assistant_actions(text, boolean, uuid, integer) TO myctx_request;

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

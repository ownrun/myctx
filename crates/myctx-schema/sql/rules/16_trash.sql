-- The trash: who can delete and restore, and what removes a record for good.
-- Every other rule hides a record in the trash. Deleting is one step for each record, so the server calls
-- these in the order of the IDs when a person deletes several.

-- Lock what deleting records of the caller changes. For several, call it for all of them first.
CREATE FUNCTION context.lock_to_delete(p_ids uuid[]) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  own uuid[] := ARRAY(SELECT x.id FROM unnest(p_ids) x (id) WHERE context.my_record_access(x.id) = 3);
BEGIN
  -- An upload spends its link before it locks the record, so take the links first here too.
  PERFORM FROM mcp.file_links WHERE target_id = ANY(own)
    OR target_id IN (SELECT v.id FROM context.record_versions v WHERE v.record_id = ANY(own)) ORDER BY digest FOR UPDATE;
  PERFORM context.lock_approvals(own);
END;
$$;

-- Move a record or, with p_version, one of its earlier versions to the trash for some days. Returns the day on
-- which it goes. It is saved here, so another setting later does not change it. The approvals of the record
-- end by a trigger.
CREATE FUNCTION context.move_to_trash(
  p_id uuid, p_revision integer, p_days integer, p_version uuid DEFAULT null
) RETURNS timestamptz
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  current_revision integer;
  gone_on timestamptz := clock_timestamp() + make_interval(days => p_days);
  number integer;
BEGIN
  IF coalesce(p_days < 0, true) THEN
    RAISE EXCEPTION 'The number of days in the trash cannot be %', p_days USING ERRCODE = '22023';
  END IF;
  PERFORM context.lock_to_delete(ARRAY[p_id]);
  SELECT r.revision INTO current_revision FROM context.records r WHERE r.id = p_id FOR NO KEY UPDATE;
  IF NOT FOUND OR NOT context.is_console() OR context.my_record_access(p_id) < 3 THEN
    RAISE EXCEPTION 'Only an owner in the console can delete' USING ERRCODE = '42501';
  ELSIF current_revision IS DISTINCT FROM p_revision THEN
    RAISE EXCEPTION 'Someone else changed the record first' USING ERRCODE = '23514', DETAIL = 'version_replaced';
  END IF;

  IF p_version IS NULL THEN
    UPDATE context.records SET deleted_at = clock_timestamp(), purge_at = gone_on WHERE id = p_id;
  ELSE
    -- Never the current version, one that the owner cannot see, or one that is in the trash already.
    UPDATE context.record_versions SET purge_at = gone_on
    WHERE id = p_version AND record_id = p_id AND purge_at IS NULL AND replaced_at > context.my_record_added_at(p_id)
    RETURNING version INTO number;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'permission denied: no such earlier version' USING ERRCODE = '42501';
    END IF;
    PERFORM context.log_change(p_id, 'UPDATE', '{purge_at}', NULL,
      jsonb_build_object('version', number), jsonb_build_object('version', number, 'purge_at', gone_on));
  END IF;
  DELETE FROM mcp.file_links WHERE p_version IS NULL AND target_id = p_id OR target_id IN (
    SELECT v.id FROM context.record_versions v WHERE v.record_id = p_id AND (p_version IS NULL OR v.id = p_version));
  RETURN gone_on;
END;
$$;

-- Lock a record and refuse unless it, or the given version of it, is in the trash and the caller can restore it.
CREATE FUNCTION context._lock_in_trash(p_id uuid, p_version uuid) RETURNS void
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  PERFORM FROM context.records WHERE id = p_id FOR NO KEY UPDATE;
  IF p_version IS NULL AND context.may_see_trash(p_id) THEN RETURN; END IF;
  IF context.is_console() AND context.my_record_access(p_id) = 3 AND EXISTS (
    SELECT FROM context.record_versions v
    WHERE v.id = p_version AND v.record_id = p_id AND v.purge_at > clock_timestamp()
      AND v.replaced_at > context.my_record_added_at(p_id)) THEN RETURN; END IF;
  RAISE EXCEPTION 'permission denied: not in the trash' USING ERRCODE = '42501';
END;
$$;

-- Take a record or one of its earlier versions out of the trash, as it was. If it was archived, it is again.
-- Returns the revision of the record.
CREATE FUNCTION context.restore_from_trash(p_id uuid, p_version uuid DEFAULT null) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  old context.record_versions;
BEGIN
  PERFORM context._lock_in_trash(p_id, p_version);
  IF p_version IS NULL THEN
    BEGIN
      -- Another record can have the import key now, also in another space or archived. An import would take the one that
      -- changed last, which is this one.
      UPDATE context.records r SET deleted_at = NULL, purge_at = NULL, external_key = CASE WHEN NOT EXISTS (
        SELECT FROM context.records o
        WHERE o.external_key = r.external_key AND o.id <> r.id AND o.deleted_at IS NULL
      ) THEN r.external_key END
      WHERE r.id = p_id;
    EXCEPTION WHEN unique_violation THEN
      -- Somebody took it at this moment.
      UPDATE context.records SET deleted_at = NULL, purge_at = NULL, external_key = NULL WHERE id = p_id;
    END;
  ELSE
    SELECT * INTO old FROM context.record_versions WHERE id = p_version;
    UPDATE context.record_versions SET purge_at = NULL WHERE id = p_version;
    PERFORM context.log_change(p_id, 'UPDATE', '{purge_at}', NULL,
      jsonb_build_object('version', old.version, 'purge_at', old.purge_at), jsonb_build_object('version', old.version));
  END IF;
  RETURN (SELECT revision FROM context.records WHERE id = p_id);
END;
$$;

-- Whether somebody else owns the record too and can restore it, or this version of it. A circle gives at most write.
CREATE FUNCTION context._has_other_owners(p_id uuid, p_version uuid) RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT EXISTS (
    SELECT FROM context.record_members m JOIN context.users u ON u.id = m.user_id AND u.enabled
    WHERE m.record_id = p_id AND m.role = 'owner' AND m.user_id <> context.acting_user_id()
      AND (p_version IS NULL OR EXISTS (
        SELECT FROM context.record_versions v
        WHERE v.id = p_version AND v.replaced_at > context._record_added_at_for_user(p_id, m.user_id))))
$$;

-- Do not wait for the last day. From now on nobody can open or restore it, and the next purge removes it.
-- Not if another owner can restore it, because they have these days for that.
-- p_purge_at is the last day that the caller saw. It differs if somebody restored it and deleted it again.
CREATE FUNCTION context.delete_now(p_id uuid, p_purge_at timestamptz, p_version uuid DEFAULT null) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  number integer;
  gone_on timestamptz := clock_timestamp();
BEGIN
  PERFORM context._lock_in_trash(p_id, p_version);
  IF context._has_other_owners(p_id, p_version) THEN
    RAISE EXCEPTION 'Another owner can still restore it' USING ERRCODE = '42501', DETAIL = 'other_owners';
  END IF;
  IF p_version IS NULL THEN
    UPDATE context.records SET purge_at = gone_on WHERE id = p_id AND purge_at = p_purge_at;
  ELSE
    UPDATE context.record_versions SET purge_at = gone_on WHERE id = p_version AND purge_at = p_purge_at
    RETURNING version INTO number;
  END IF;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'It was deleted again in the meantime' USING ERRCODE = '23514', DETAIL = 'version_replaced';
  ELSIF p_version IS NOT NULL THEN
    PERFORM context.log_change(p_id, 'UPDATE', '{purge_at}', NULL,
      jsonb_build_object('version', number, 'purge_at', p_purge_at),
      jsonb_build_object('version', number, 'purge_at', gone_on));
  END IF;
END;
$$;

-- What the caller can restore. For an earlier version, version_id and version are set. With other_owners, it
-- cannot be deleted for good before its last day.
CREATE FUNCTION context.my_trash() RETURNS TABLE (
  record_id uuid, version_id uuid, version integer, kind text, title text, space text, prefix text,
  deleted_at timestamptz, deleted_by text, purge_at timestamptz, other_owners boolean
)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT t.id, t.version_id, t.version, r.kind, r.title, r.space, r.prefix, l.changed_at, context.person_name(l.changed_by), t.purge_at,
    context._has_other_owners(t.id, t.version_id)
  FROM (
    SELECT r.id, NULL::uuid, NULL::integer, r.purge_at FROM context.records r
    WHERE r.purge_at > clock_timestamp() AND context.may_see_trash(r.id)
    UNION ALL
    SELECT v.record_id, v.id, v.version, v.purge_at FROM context.record_versions v
    WHERE v.purge_at > clock_timestamp() AND context.is_console() AND context.my_record_access(v.record_id) = 3
      AND v.replaced_at > context.my_record_added_at(v.record_id)
  ) t (id, version_id, version, purge_at)
  JOIN context.records r ON r.id = t.id
  LEFT JOIN LATERAL (
    SELECT a.changed_at, a.changed_by FROM context.audit_log a
    WHERE a.record_id = t.id AND 'purge_at' = ANY(a.changed_fields)
      AND a.new_data ->> 'version' IS NOT DISTINCT FROM t.version::text
    ORDER BY a.id DESC LIMIT 1
  ) l ON true
  ORDER BY l.changed_at DESC, t.id, t.version
$$;

-- How much of the caller's trash waits for the next purge, and since when. A purge runs once a day, so more
-- than a day means that it does not run. It does not say what waits.
CREATE FUNCTION context.my_overdue_trash() RETURNS TABLE (records bigint, versions bigint, since timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT count(*) FILTER (WHERE NOT d.earlier), count(*) FILTER (WHERE d.earlier), min(d.purge_at)
  FROM (
    SELECT false, r.purge_at FROM context.records r
    WHERE r.purge_at <= clock_timestamp() AND context.is_console()
      AND context._account_record_access(r.id, context.acting_user_id()) = 3
    UNION ALL
    SELECT true, v.purge_at FROM context.record_versions v
    WHERE v.purge_at <= clock_timestamp() AND context.is_console() AND context.my_record_access(v.record_id) = 3
      AND v.replaced_at > context.my_record_added_at(v.record_id)
  ) d (earlier, purge_at)
$$;
GRANT EXECUTE ON FUNCTION context.lock_to_delete(uuid[]), context.move_to_trash(uuid, integer, integer, uuid),
context.restore_from_trash(uuid, uuid),
context.delete_now(uuid, timestamptz, uuid),
context.my_trash(),
context.my_overdue_trash() TO myctx_request;

-- Once a record is gone, the log still tells its last owners what it was called, who deleted it and when.
CREATE POLICY removed ON context.audit_log FOR SELECT
USING (
  table_name = 'context.records' AND action = 'DELETE' AND (SELECT context.is_console())
  AND old_data -> 'owners' ? (SELECT context.acting_user_id()::text)
);

-- Remove what is due, at most p_limit records at once. The database owner calls this directly and the worker through
-- mcp.purge_due with a maintenance lease. `myctx gc` repeats it until it returns zero for both, because every save
-- waits for the counters of the quota
-- until the transaction ends. Afterwards it calls rebuild_vocabulary, and VACUUM (ANALYZE), because
-- PostgreSQL keeps samples of texts. Stored contents go in a step of their own.
CREATE FUNCTION context.purge_trash(p_limit integer DEFAULT 100) RETURNS TABLE (records integer, versions integer)
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  locked uuid[];
  recs uuid[];
  vers uuid[];
  gone uuid[];
BEGIN
  -- Not from the trash, but this runs each day. What stays is what was done, when and with which result, and
  -- the entry in context.audit_log.
  DELETE FROM context.action_requests WHERE (item_list IS NOT NULL OR action ->> 'do' = 'send_mail')
    AND answer_until <= clock_timestamp();
  UPDATE ingest.file_changes SET version_id = NULL, external_key = NULL, agent_id = NULL, runs_until = NULL
  WHERE runs_until < clock_timestamp() - interval '1 day';
  UPDATE ingest.mail_changes SET external_key = NULL, sealed = NULL
  WHERE changed_at < clock_timestamp() - interval '90 days' AND (external_key IS NOT NULL OR sealed IS NOT NULL);

  locked := ARRAY(
    WITH due AS (
      SELECT id FROM context.records WHERE purge_at <= clock_timestamp()
      UNION
      SELECT record_id FROM context.record_versions WHERE purge_at <= clock_timestamp()
    )
    SELECT r.id FROM context.records r WHERE r.id IN (SELECT id FROM due)
    ORDER BY r.id LIMIT p_limit FOR UPDATE OF r);
  -- Look again: someone may have restored one while this waited for the lock.
  recs := ARRAY(SELECT id FROM context.records WHERE id = ANY(locked) AND purge_at <= clock_timestamp());
  vers := ARRAY(SELECT v.id FROM context.record_versions v
    WHERE v.record_id = ANY(locked) AND v.record_id <> ALL(recs) AND v.purge_at <= clock_timestamp());
  gone := vers || ARRAY(SELECT v.id FROM context.record_versions v WHERE v.record_id = ANY(recs));

  -- What stays in the log. The last entry that changed deleted_at says who deleted the record.
  INSERT INTO context.audit_log (table_name, action, record_id, revision, space, changed_at, changed_by, actor_app, old_data)
  SELECT 'context.records', 'DELETE', r.id, r.revision, r.space, r.deleted_at, l.changed_by, l.actor_app,
    jsonb_build_object('title', r.title, 'kind', r.kind, 'owners', ARRAY(
      SELECT m.user_id FROM context.record_members m WHERE m.record_id = r.id AND m.role = 'owner' ORDER BY m.user_id))
  FROM context.records r LEFT JOIN LATERAL (
    SELECT a.changed_by, a.actor_app FROM context.audit_log a
    WHERE a.record_id = r.id AND 'deleted_at' = ANY(a.changed_fields) ORDER BY a.id DESC LIMIT 1
  ) l ON true
  WHERE r.id = ANY(recs) ORDER BY r.id;

  -- What else the log says about them, also about links from other records. Old entries have the notes.
  DELETE FROM context.audit_log a
  WHERE a.record_id = ANY(recs) AND NOT (a.table_name = 'context.records' AND a.action = 'DELETE')
    OR a.table_name IN ('context.record_links', 'context.document_links')
    AND coalesce(a.new_data, a.old_data) ->> 'to_id' = ANY(recs::text[]);

  -- What names a record without a key. A finished upload keeps the name and description for some days. An
  -- open one must still be ended in the store, so only its texts go. A file that it already added to a
  -- document stays, and so does its upload.
  DELETE FROM mcp.file_links WHERE target_id = ANY(recs || gone);
  DELETE FROM context.action_requests q WHERE q.records && recs;
  DELETE FROM mcp.blob_uploads u WHERE u.file_id = ANY(gone) OR u.published_version_id = ANY(gone)
    OR u.status = 'aborted' AND (u.document_id = ANY(recs) OR u.replace_file_id = ANY(gone));
  UPDATE mcp.blob_uploads u SET status = 'abort_requested', filename = 'deleted', description = '',
    sealed_description = NULL, details = '{}', reason = 'deleted', in_flight_part = NULL, in_flight_attempt_id = NULL, in_flight_until = NULL, updated_at = now()
  WHERE u.status <> 'published' AND (u.document_id = ANY(recs) OR u.replace_file_id = ANY(gone))
    AND u.published_version_id IS NULL AND NOT EXISTS (SELECT FROM context.record_versions v WHERE v.id = u.file_id);

  -- What came from a mailbox or Paperless stays hidden there, as if the owner of the connected account had dismissed it. So neither
  -- the sync nor an assistant that looks for new mail brings it back.
  INSERT INTO ingest.email_triage (connected_account_id, owner_user_id, external_key)
  SELECT p.id, p.owner_user_id, i.external_key
  FROM context.record_imports i JOIN context.records r ON r.id = i.record_id
  JOIN ingest.connected_accounts p ON p.id = split_part(i.external_key, ':', 2)::uuid
  WHERE r.id = ANY(recs) AND r.kind = 'document'
    AND i.external_key ~ '^(email:[0-9a-f]{32}:[0-9a-f]{24}|paperless:[0-9a-f]{32}:[0-9]{1,12})$'
  ORDER BY p.id, i.external_key COLLATE "C" -- The order in which the server locks them too.
  FOR KEY SHARE OF p -- Skips a connected account that is being removed.
  ON CONFLICT DO NOTHING;

  -- Old reads name the field that was read, such as passport_number.
  UPDATE mcp.auth_audit_log SET details = details - 'key'
  WHERE details ? 'key'
    AND coalesce(details ->> 'record_id', details ->> 'document_id', details ->> 'item_id') = ANY(recs::text[]);

  PERFORM context._move_pages(ARRAY(SELECT v.record_id FROM context.record_versions v WHERE v.id = ANY(vers)), vers);
  -- Everything else goes with the record or the version by its key, and triggers give back the quota. That comes
  -- last, because from then on every save waits.
  DELETE FROM context.records WHERE id = ANY(recs);
  DELETE FROM context.record_versions WHERE id = ANY(vers);

  RETURN QUERY SELECT cardinality(recs), cardinality(vers);
END;
$$;

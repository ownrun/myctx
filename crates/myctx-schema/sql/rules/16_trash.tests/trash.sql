-- Who can delete and restore, what the others still see, and what comes back.
BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/blob.sql
INSERT INTO context.users (username) VALUES ('t_mom'), ('t_dad'), ('t_lee');

CREATE FUNCTION pg_temp.act(p_name text, p_scopes text DEFAULT 'console:full', p_agent text DEFAULT '') RETURNS void
LANGUAGE sql AS $$
  SELECT set_config('myctx.user_id', context.resolve_user_id(p_name)::text, true), set_config('myctx.scopes', p_scopes, true),
    set_config('myctx.agent_id', p_agent, true)
$$;
CREATE FUNCTION pg_temp.refused(p_call text) RETURNS boolean LANGUAGE plpgsql AS $$
BEGIN
  EXECUTE p_call;
  RETURN false;
EXCEPTION WHEN insufficient_privilege THEN RETURN true;
END $$;
-- What the caller finds of a record outside the trash.
CREATE FUNCTION pg_temp.traces(p_id uuid) RETURNS bigint LANGUAGE sql AS $$
  SELECT (SELECT count(*) FROM context.records WHERE id = p_id) + (SELECT count(*) FROM context.record_texts WHERE record_id = p_id)
    + (SELECT count(*) FROM context.record_versions WHERE record_id = p_id) + (SELECT count(*) FROM context.record_titles WHERE record_id = p_id)
    + (SELECT count(*) FROM context.record_links WHERE p_id IN (from_id, to_id))
    + (SELECT count(*) FROM context.record_members WHERE record_id = p_id) + (SELECT count(*) FROM context.audit_log WHERE record_id = p_id)
    + (SELECT count(*) FROM context.search('Passport') WHERE id = p_id)
$$;

DO $$
DECLARE
  lee uuid := context.resolve_user_id('t_lee');
  mom uuid := context.resolve_user_id('t_mom');
  aid text := repeat('a', 64);
  all_scopes text := 'context:read,context:write,vault:read,vault:write,sharing:write';
  key text := 'paperless:0123456789abcdef0123456789abcdef:7';
  doc uuid; file uuid; first uuid; replacement uuid; elsewhere uuid; link bytea; caller record; item record;
  gone_on timestamptz; n bigint; rev integer;
BEGIN
  INSERT INTO context.agents (user_id, agent_id, default_name) VALUES (mom, aid, 'Helper');
  PERFORM pg_temp.act('t_mom');
  SET LOCAL ROLE myctx_request;
  INSERT INTO context.circles (name) VALUES ('t_home');
  INSERT INTO context.circle_members (circle, user_id, role) VALUES ('t_home', context.resolve_user_id('t_dad'), 'write');
  doc := context.add_record('document', 't_home', 'Passport', 'Old number');
  first := pg_temp.current_version(doc);
  PERFORM pg_temp.save(doc, p_body => 'New number');
  file := context.add_record('file', 't_home', 'scan.pdf', p_mime => 'application/pdf', p_checksum => pg_temp.blob('x'), p_attach_to => doc);
  RESET ROLE;
  UPDATE context.records SET external_key = key WHERE id = doc;
  INSERT INTO context.record_grants (user_id, agent_id, record_id, asked, level, granted_at)
    VALUES (mom, aid, doc, 'edit', 'edit', now()), (mom, aid, file, 'read', NULL, NULL);
  FOREACH link IN ARRAY ARRAY[doc, first, file, pg_temp.current_version(file)]::text[]::bytea[] LOOP
    INSERT INTO mcp.file_links (digest, owner_id, kind, target_id, payload, issued_at, expires_at)
      VALUES (sha256(link), mom, 'upload', convert_from(link, 'UTF8')::uuid, '{}', now(), now() + interval '1 hour');
  END LOOP;

  -- Only an owner in the console. Dad can write, Lee sees nothing, and the assistant has an approval to edit.
  FOR caller IN SELECT * FROM (VALUES ('t_dad', 'console:full', ''), ('t_lee', 'console:full', ''),
      ('t_mom', all_scopes, aid), ('t_mom', 'console:full', aid)) c (person, scopes, agent) LOOP
    PERFORM pg_temp.act(caller.person, caller.scopes, caller.agent);
    SET LOCAL ROLE myctx_request;
    ASSERT pg_temp.refused(format('SELECT context.move_to_trash(%L, %s, 30)', doc, 3)), 'deleted by ' || caller::text;
    ASSERT pg_temp.refused(format('SELECT context.move_to_trash(%L, %s, 30, %L)', doc, 3, first)), 'deleted a version: ' || caller::text;
    ASSERT pg_temp.refused(format('UPDATE context.records SET deleted_at = now(), purge_at = now() WHERE id = %L', doc)), 'UPDATE';
    RESET ROLE;
  END LOOP;

  PERFORM pg_temp.act('t_mom');
  SET LOCAL ROLE myctx_request;
  SELECT revision INTO rev FROM context.records WHERE id = doc;
  BEGIN
    PERFORM context.move_to_trash(doc, rev - 1, 30);
    RAISE EXCEPTION 'FAIL: deleted something that someone else changed';
  EXCEPTION WHEN check_violation THEN NULL; END;
  FOR n IN SELECT unnest(ARRAY[NULL, -1]) LOOP
    BEGIN
      PERFORM context.move_to_trash(doc, rev, n::integer, first);
      RAISE EXCEPTION 'FAIL: % days in the trash', n;
    EXCEPTION WHEN invalid_parameter_value THEN NULL; END;
  END LOOP;

  -- An earlier version. The current one stays, and nobody else learns of the deletion of the old one.
  ASSERT pg_temp.refused(format('SELECT context.move_to_trash(%L, %s, 30, %L)', doc, rev, pg_temp.current_version(doc))), 'the current version';
  ASSERT pg_temp.refused(format('SELECT context.move_to_trash(%L, 1, 30, %L)', file, first)), 'a version of another record';
  gone_on := context.move_to_trash(doc, rev, 30, first);
  ASSERT gone_on BETWEEN clock_timestamp() + interval '29 days' AND clock_timestamp() + interval '31 days', gone_on;
  ASSERT pg_temp.refused(format('SELECT context.move_to_trash(%L, %s, 3000, %L)', doc, rev, first)), 'the last day cannot change';
  ASSERT (SELECT count(*) FROM context.record_history WHERE record_id = doc) = 1, 'the history of the owner';
  SELECT * INTO item FROM context.my_trash();
  ASSERT (item.record_id, item.version_id, item.version, item.title, item.deleted_by, item.purge_at)
    IS NOT DISTINCT FROM (doc, first, 1, 'Passport', 't_mom', gone_on) AND NOT item.other_owners, item;
  PERFORM pg_temp.act('t_dad');
  ASSERT NOT EXISTS (SELECT FROM context.my_trash()), 'the trash of Mom';
  ASSERT (SELECT count(*) FROM context.record_versions WHERE record_id = doc) = 1, 'Dad reads a deleted version';
  ASSERT pg_temp.refused(format('SELECT context.log_opened(%L)', first)), 'Dad opens a deleted version';
  ASSERT pg_temp.refused(format('SELECT context.restore_from_trash(%L, %L)', doc, first)), 'Dad restores a version';
  ASSERT pg_temp.refused(format('SELECT context.delete_now(%L, %L, %L)', doc, gone_on, first)), 'Dad deletes a version now';
  PERFORM pg_temp.act('t_mom');
  ASSERT context.restore_from_trash(doc, first) = rev, 'a version changes no revision';
  ASSERT (SELECT count(*) FROM context.record_history WHERE record_id = doc) = 2 AND NOT EXISTS (SELECT FROM context.my_trash()), 'restored version';
  ASSERT pg_temp.refused(format('SELECT context.restore_from_trash(%L, %L)', doc, first)), 'it is not in the trash';
  ASSERT pg_temp.refused(format('SELECT context.restore_from_trash(%L)', doc)), 'the record is not in the trash';
  ASSERT pg_temp.refused(format('SELECT context.delete_now(%L, %L)', doc, gone_on)), 'delete now only from the trash';
  -- Restored and deleted again. Mom confirmed the deletion before that.
  BEGIN
    PERFORM context.move_to_trash(doc, rev, 30, first), context.delete_now(doc, gone_on, first);
    RAISE EXCEPTION 'FAIL: deleted a version for good that came back in the meantime';
  EXCEPTION WHEN check_violation THEN NULL; END;
  PERFORM context.delete_now(doc, context.move_to_trash(doc, rev, 30, first), first);
  ASSERT (SELECT (l.old_data ->> 'purge_at')::timestamptz > now() + interval '29 days'
      AND l.new_data ->> 'version' = '1' AND (l.new_data ->> 'purge_at')::timestamptz <= clock_timestamp()
    FROM context.audit_log l WHERE l.record_id = doc ORDER BY l.id DESC LIMIT 1), 'the log of deleting a version now';
  ASSERT NOT EXISTS (SELECT FROM context.record_versions WHERE id = first), 'the owner reads a version that is due';
  ASSERT pg_temp.refused(format('SELECT context.log_opened(%L)', first)), 'the owner opens a version that is due';
  ASSERT pg_temp.refused(format('SELECT context.restore_from_trash(%L, %L)', doc, first)), 'restored a version that is due';
  ASSERT pg_temp.refused(format('SELECT context.restore_version(%L, %s, %L)', doc, rev, first)), 'went back to a deleted version';
  ASSERT (SELECT (records, versions) = (0, 1) AND since <= clock_timestamp() FROM context.my_overdue_trash()), 'overdue version';
  RESET ROLE;
  ASSERT (SELECT count(*) FROM mcp.file_links) = 3, 'links to the version';

  -- Someone who became an owner later cannot see what was replaced before, so they cannot delete it either.
  UPDATE context.record_versions SET purge_at = NULL WHERE id = first;
  INSERT INTO context.record_members (record_id, user_id, role) VALUES (doc, lee, 'owner');
  PERFORM pg_temp.act('t_lee');
  SET LOCAL ROLE myctx_request;
  ASSERT pg_temp.refused(format('SELECT context.move_to_trash(%L, %s, 30, %L)', doc, rev, first)), 'a version from before';

  -- So it does not wait for them. The version that they saw does.
  PERFORM pg_temp.act('t_mom');
  gone_on := context.move_to_trash(doc, rev, 30, first);
  ASSERT (SELECT NOT other_owners FROM context.my_trash()), 'Lee never saw it';
  PERFORM context.delete_now(doc, gone_on, first);
  RESET ROLE;
  UPDATE context.record_versions SET purge_at = NULL, replaced_at = clock_timestamp() WHERE id = first;
  SET LOCAL ROLE myctx_request;
  gone_on := context.move_to_trash(doc, rev, 30, first);
  ASSERT (SELECT other_owners FROM context.my_trash()), 'Lee saw it';
  ASSERT pg_temp.refused(format('SELECT context.delete_now(%L, %L, %L)', doc, gone_on, first)), 'a version that Lee can restore';
  RESET ROLE;
  UPDATE context.users SET enabled = false WHERE id = lee;
  SET LOCAL ROLE myctx_request;
  ASSERT (SELECT NOT other_owners FROM context.my_trash()), 'a disabled account restores nothing';
  RESET ROLE;
  UPDATE context.users SET enabled = true WHERE id = lee;
  SET LOCAL ROLE myctx_request;
  PERFORM context.restore_from_trash(doc, first);

  -- The whole record, archived before. It is gone for everybody, and the file that is attached stays.
  PERFORM pg_temp.act('t_mom');
  UPDATE context.records SET archived_at = now() WHERE id = doc RETURNING revision INTO rev;
  gone_on := context.move_to_trash(doc, rev, 30);
  FOR caller IN SELECT * FROM (VALUES ('t_mom', 'console:full', ''), ('t_dad', 'console:full', ''), ('t_lee', 'console:full', ''),
      ('t_mom', all_scopes, aid), ('t_mom', 'context:read,vault:read', '')) c (person, scopes, agent) LOOP
    PERFORM pg_temp.act(caller.person, caller.scopes, caller.agent);
    ASSERT pg_temp.traces(doc) = 0, 'still there for ' || caller::text;
    ASSERT (SELECT count(*) FROM context.my_trash()) = (caller.scopes = 'console:full' AND caller.person <> 't_dad')::integer, 'trash of ' || caller::text;
    IF caller.scopes <> 'console:full' OR caller.person = 't_dad' THEN
      ASSERT pg_temp.refused(format('SELECT context.restore_from_trash(%L)', doc)), 'restored by ' || caller::text;
      ASSERT pg_temp.refused(format('SELECT context.delete_now(%L, %L)', doc, gone_on)), 'deleted now by ' || caller::text;
    END IF;
    ASSERT pg_temp.refused(format('SELECT context.save_record(%L, %s, NULL, NULL, %L)', doc, rev + 1, 'x')), 'saved by ' || caller::text;
    ASSERT pg_temp.refused(format('SELECT context.move_to_trash(%L, %s, 3000)', doc, rev + 1)), 'moved the last day: ' || caller::text;
    ASSERT pg_temp.refused(format('INSERT INTO context.record_members (record_id, user_id, role) VALUES (%L, %L, %L)', doc, mom, 'read')), 'shared';
  END LOOP;
  PERFORM pg_temp.act('t_dad');
  ASSERT EXISTS (SELECT FROM context.records WHERE id = file), 'the file went too';
  ASSERT pg_temp.refused(format('SELECT context.add_record(''file'', ''t_home'', ''late.pdf'', p_mime => ''application/pdf'', p_checksum => %L, p_attach_to => %L)',
    (SELECT checksum FROM context.record_versions WHERE record_id = file), doc)), 'an upload that ends late';
  RESET ROLE;
  ASSERT (SELECT array_agg(record_id) FROM context.record_grants) = ARRAY[file], 'approvals of the record';
  ASSERT (SELECT count(*) FROM mcp.file_links) = 2, 'links to the record';

  -- Another record took the import key, so the restored one loses its own. It is archived again.
  PERFORM pg_temp.act('t_mom');
  SET LOCAL ROLE myctx_request;
  replacement := context.add_record('document', 't_home', 'Again');
  RESET ROLE;
  UPDATE context.records SET external_key = key WHERE id = replacement;
  PERFORM pg_temp.act('t_lee');
  SET LOCAL ROLE myctx_request;
  rev := context.restore_from_trash(doc);
  PERFORM pg_temp.act('t_mom');
  ASSERT (SELECT (revision, archived_at IS NOT NULL, deleted_at, purge_at, external_key) IS NOT DISTINCT FROM (rev, true, NULL::timestamptz, NULL::timestamptz, NULL::context.external_key)
    FROM context.records WHERE id = doc), 'restored';
  UPDATE context.records SET archived_at = NULL WHERE id = doc RETURNING revision INTO rev;
  ASSERT pg_temp.traces(doc) > 10 AND (SELECT body = 'New number' FROM context.record_texts WHERE record_id = doc), 'all of it is back';
  PERFORM pg_temp.act('t_mom', all_scopes, aid);
  ASSERT context.my_grant(doc) IS NULL, 'the approval came back';
  -- With its key free, it keeps it.
  PERFORM pg_temp.act('t_mom');
  PERFORM context.move_to_trash(replacement, 2, 30), context.restore_from_trash(replacement);
  ASSERT (SELECT external_key = key FROM context.records WHERE id = replacement), 'the key is free';
  -- An import finds its record in any space, so a record in another space takes the key too, archived or not.
  PERFORM context.move_to_trash(replacement, (SELECT revision FROM context.records WHERE id = replacement), 30);
  elsewhere := context.add_record('document', 't_mom', 'Elsewhere');
  RESET ROLE;
  UPDATE context.records SET external_key = key, archived_at = now() WHERE id = elsewhere;
  SET LOCAL ROLE myctx_request;
  PERFORM context.restore_from_trash(replacement);
  ASSERT (SELECT external_key IS NULL FROM context.records WHERE id = replacement), 'an archived record lost the key';
  RESET ROLE;
  UPDATE context.records SET external_key = key WHERE id = replacement;
  SET LOCAL ROLE myctx_request;
  PERFORM context.move_to_trash(replacement, (SELECT revision FROM context.records WHERE id = replacement), 30);
  RESET ROLE;
  UPDATE context.records SET archived_at = NULL WHERE id = elsewhere;
  SET LOCAL ROLE myctx_request;
  PERFORM context.restore_from_trash(replacement);
  ASSERT (SELECT external_key IS NULL FROM context.records WHERE id = replacement), 'two records with one import key';

  -- Lee owns it too, so it stays in the trash until its last day.
  gone_on := context.move_to_trash(doc, rev, 30);
  ASSERT (SELECT other_owners FROM context.my_trash() WHERE record_id = doc), 'Lee can restore it';
  ASSERT pg_temp.refused(format('SELECT context.delete_now(%L, %L)', doc, gone_on)), 'took the days of another owner';
  PERFORM pg_temp.act('t_lee');
  rev := context.restore_from_trash(doc);
  RESET ROLE;
  DELETE FROM context.record_members WHERE record_id = doc AND user_id = lee;
  PERFORM pg_temp.act('t_mom');
  SET LOCAL ROLE myctx_request;

  -- After the last day nobody can restore it. The trash only counts it.
  -- An earlier deletion is not this one.
  BEGIN
    PERFORM context.move_to_trash(doc, rev, 30), context.delete_now(doc, gone_on);
    RAISE EXCEPTION 'FAIL: deleted for good what came back in the meantime';
  EXCEPTION WHEN check_violation THEN NULL; END;
  PERFORM context.delete_now(doc, context.move_to_trash(doc, rev, 30));
  ASSERT pg_temp.traces(doc) = 0 AND NOT EXISTS (SELECT FROM context.my_trash()), 'open after Delete now';
  ASSERT pg_temp.refused(format('SELECT context.restore_from_trash(%L)', doc)), 'restored after Delete now';
  ASSERT (SELECT (records, versions) = (1, 0) FROM context.my_overdue_trash()), 'overdue record';
  PERFORM pg_temp.act('t_dad');
  ASSERT (SELECT (records, versions, since) IS NOT DISTINCT FROM (0::bigint, 0::bigint, NULL::timestamptz) FROM context.my_overdue_trash()), 'overdue for Dad';
  PERFORM pg_temp.act('t_mom', 'console:full', aid);
  ASSERT (SELECT records = 0 FROM context.my_overdue_trash()), 'overdue for an assistant';
  RESET ROLE;
END $$;
ROLLBACK;

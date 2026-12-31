-- The person limits an assistant to levels and selected records, through the normal roles. Nothing that they
-- set makes a record visible that they cannot see. 01_access.tests/layers.sql has the levels in detail.
BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/files.sql
\ir ../../helpers/blob.sql
\ir ../../helpers/assistants.sql
INSERT INTO context.users (username) VALUES ('limit_owner'), ('limit_other');
INSERT INTO context.embedding_users (user_id, include_files)
SELECT
  id,
  true
FROM context.users
WHERE username IN ('limit_owner', 'limit_other');

-- What the caller sees of everything that lists or searches records.
CREATE FUNCTION pg_temp.sees() RETURNS text LANGUAGE plpgsql AS $$
DECLARE
  titles text := (SELECT string_agg(title, ', ' ORDER BY title) FROM context.records);
BEGIN
  IF (SELECT array_agg(id ORDER BY id) FROM context.embedding_search_records() d (id))
     IS DISTINCT FROM (SELECT array_agg(r.id ORDER BY r.id) FROM context.records r WHERE context.may_read(r.id)) THEN
    RAISE EXCEPTION 'FAIL: search by meaning and the records differ';
  END IF;
  RETURN titles;
END $$;

DO $$
DECLARE
  uid uuid := context.resolve_user_id('limit_owner');
  other_uid uuid := context.resolve_user_id('limit_other');
  direct uuid;
  shared uuid;
  hidden uuid;
  scan uuid;
  foreign_doc uuid;
  gone uuid;
  aid text;
  question uuid;
  detail text;
  item record;
  revision bigint;
BEGIN
  SET LOCAL ROLE myctx_user;
  PERFORM set_config('myctx.reason', 'exercise agent limits', true);
  PERFORM pg_temp.console(other_uid);
  foreign_doc := context.add_record('document', 'limit_other', 'Other');
  PERFORM pg_temp.console(uid);
  INSERT INTO context.circles (name) VALUES ('agent_selected'), ('agent_hidden');
  direct := context.add_record('document', 'limit_owner', 'Direct');
  shared := context.add_record('document', 'limit_owner', 'Group note');
  hidden := context.add_record('document', 'limit_owner', 'Concealed');
  scan := context.add_record('file', 'limit_owner', 'scan.txt', p_mime => 'text/plain', p_checksum => pg_temp.blob('x'));
  INSERT INTO context.record_circles (record_id, circle, access) VALUES
    (shared, 'agent_selected', 'read'), (shared, 'agent_hidden', 'read'), (hidden, 'agent_hidden', 'read');
  INSERT INTO context.record_links (from_id, to_id, relation) VALUES (direct, hidden, 'evidence_for');
  PERFORM pg_temp.same('log of the circles', (SELECT string_agg(DISTINCT space, ', ' ORDER BY space) FROM context.audit_log
    WHERE table_name ~ 'circle'), 'agent_hidden, agent_selected');

  -- Every statement below names its assistant or is the console.
  PERFORM set_config('myctx.caller', '', true);
  PERFORM pg_temp.assistant(uid, 'sibling');
  PERFORM pg_temp.assistant(uid, 'app');
  aid := current_setting('myctx.agent_id');
  PERFORM pg_temp.same('no limits', pg_temp.sees(), 'Concealed, Direct, Group note, scan.txt');
  -- An assistant cannot set limits, also not with rights for the console, and sees no settings.
  PERFORM pg_temp.same('an assistant sets limits', context.set_agent_access(aid, 0, true, 'edit', '{}', '{}')::text, 'false');
  PERFORM set_config('myctx.scopes', 'console:full', true);
  PERFORM pg_temp.same('an assistant with rights for the console',
    concat_ws(' ', context.set_agent_access(aid, 0, true, 'edit', '{}', '{}'), context.limit_new_agents(true), context.forget_agent(aid),
      context.agent_includes(aid, direct), context.new_agents_limited(), (SELECT count(*) FROM context.agents)), 'f f f f 0');

  -- The console takes only records and circles that the person has, and only on the settings that it showed.
  PERFORM pg_temp.console(other_uid);
  PERFORM pg_temp.same('the assistant of another person', context.set_agent_access(aid, 0, false, 'find', '{}', '{}')::text, 'false');
  PERFORM pg_temp.console(uid);
  PERFORM pg_temp.same('a record of another person',
    context.set_agent_access(aid, 0, true, 'edit', ARRAY[foreign_doc], '{}')::text, 'false');
  gone := context.add_record('document', 'limit_owner', 'Deleted');
  PERFORM context.move_to_trash(gone, 1, 30);
  PERFORM pg_temp.same('a record in the trash',
    context.set_agent_access(aid, 0, true, 'edit', ARRAY[gone], '{}')::text, 'false');
  PERFORM pg_temp.same('a selection',
    context.set_agent_access(aid, 0, true, 'edit', ARRAY[direct, scan], ARRAY['agent_selected'])::text, 'true');
  PERFORM pg_temp.same('old settings', context.set_agent_access(aid, 0, false, 'edit', '{}', '{}')::text, 'false');
  PERFORM pg_temp.same('a level that is none',
    pg_temp.refusal(format('SELECT context.set_agent_access(%L, 1, false, ''all'', ''{}'', ''{}'')', aid)), '23514');

  PERFORM pg_temp.assistant(uid, 'app');
  PERFORM pg_temp.same('selected records', pg_temp.sees(), 'Direct, Group note, scan.txt');
  IF context.my_record_access(hidden) <> 0
     OR EXISTS (SELECT FROM context.record_links) OR EXISTS (SELECT FROM context.record_versions WHERE record_id = hidden)
     OR EXISTS (SELECT FROM context.audit_log WHERE record_id = hidden)
     OR EXISTS (SELECT FROM context.my_circles() WHERE circle = 'agent_hidden')
     OR EXISTS (SELECT FROM context.record_circles WHERE circle = 'agent_hidden') THEN
    RAISE EXCEPTION 'FAIL: a record or circle outside the selection'; END IF;
  PERFORM pg_temp.same('log of the selected circles', (SELECT string_agg(DISTINCT concat_ws(' ', table_name, space), ', ')
    FROM context.audit_log WHERE table_name ~ 'circle'), 'context.circles agent_selected, context.record_circles agent_selected');
  IF context.has_scope('sharing:write') THEN RAISE EXCEPTION 'FAIL: a limited assistant can share'; END IF;
  UPDATE context.circles SET archived_at = now() WHERE name = 'agent_selected';
  IF FOUND THEN RAISE EXCEPTION 'FAIL: a limited assistant archived a selected circle'; END IF;
  PERFORM pg_temp.same('a new record outside the selection',
    pg_temp.refusal('SELECT context.add_record(''document'', ''limit_owner'', ''Unselected'')'), '42501');
  BEGIN
    UPDATE context.records SET space = 'agent_hidden' WHERE id = shared;
  EXCEPTION WHEN insufficient_privilege THEN
    GET STACKED DIAGNOSTICS detail = PG_EXCEPTION_DETAIL;
  END;
  PERFORM pg_temp.same('a move out of the selection', detail, 'sharing_scope_required');
  -- A lower level counts for documents and files. A question cannot reach what is outside the selection either.
  PERFORM pg_temp.console(uid);
  PERFORM context.set_agent_access(aid, 1, true, 'find', NULL, NULL);
  PERFORM pg_temp.assistant(uid, 'app');
  IF EXISTS (SELECT FROM unnest(ARRAY[direct, scan]) x (id) WHERE context.may_read(x.id))
     OR EXISTS (SELECT FROM context.record_versions) THEN
    RAISE EXCEPTION 'FAIL: more than the level Find'; END IF;
  PERFORM pg_temp.same('asking', pg_temp.ask(ARRAY[hidden, scan, foreign_doc]),
    'Concealed not_found, Other not_found, scan.txt pending');

  -- An approval counts beside the level. It ends when the record leaves the selection, and does not come back.
  SELECT question_id INTO STRICT question FROM context.ask_access(ARRAY[scan], NULL);
  PERFORM pg_temp.console(uid);
  PERFORM context.answer_question(question, ARRAY[scan], '{read}', '{until_ended}');
  PERFORM pg_temp.assistant(uid, 'app');
  PERFORM pg_temp.same('approved', (SELECT count(*)::text FROM context.read_approved(scan)), '1');
  PERFORM pg_temp.console(uid);
  PERFORM context.set_agent_access(aid, 2, true, 'find', ARRAY[scan], '{agent_selected}');
  PERFORM pg_temp.same('still selected', (SELECT count(*)::text FROM context.record_grants), '1');
  PERFORM context.set_agent_access(aid, 3, true, 'find', '{}', '{agent_selected}');
  PERFORM pg_temp.same('no longer selected', (SELECT count(*)::text FROM context.record_grants), '0');
  PERFORM context.set_agent_access(aid, 4, true, 'find', ARRAY[scan], '{agent_selected}');
  PERFORM pg_temp.same('selected again', (SELECT count(*)::text FROM context.record_grants), '0');
  PERFORM pg_temp.same('only a level', context.set_agent_access(aid, 5, true, 'read', NULL, NULL)::text, 'true');
  PERFORM pg_temp.same('the selection stays', (SELECT count(*)::text FROM context.agent_records WHERE agent_id = aid)
    || (SELECT count(*)::text FROM context.agent_circles WHERE agent_id = aid), '11');

  -- A selected circle is what the circle holds now.
  DELETE FROM context.record_circles WHERE circle = 'agent_selected' AND record_id = shared;
  PERFORM pg_temp.same('includes', concat_ws(' ', context.agent_includes(aid, shared), context.agent_includes(aid, scan)), 'f t');
  PERFORM pg_temp.assistant(uid, 'app');
  PERFORM pg_temp.same('after the circle lost a record', pg_temp.sees(), 'scan.txt');
  PERFORM pg_temp.console(uid);
  INSERT INTO context.record_circles (record_id, circle, access) VALUES (shared, 'agent_selected', 'read');
  PERFORM pg_temp.assistant(uid, 'app');
  PERFORM pg_temp.same('after the circle got it back', pg_temp.sees(), 'Group note, scan.txt');
  PERFORM pg_temp.assistant(uid, 'sibling');
  PERFORM pg_temp.same('another assistant', pg_temp.sees(), 'Concealed, Direct, Group note, scan.txt');

  -- A lost assistant ID must not lift the limits, even though the scopes are valid.
  PERFORM set_config('myctx.agent_id', '', true);
  detail := NULL;
  BEGIN
    PERFORM count(*) FROM context.records;
  EXCEPTION WHEN raise_exception THEN detail := SQLERRM;
  END;
  PERFORM pg_temp.same('a missing assistant ID', detail, 'Unidentified caller');
  PERFORM set_config('myctx.caller', 'background', true);
  PERFORM pg_temp.same('background work', (SELECT count(*)::text FROM context.records), '4');

  -- An assistant with limits, a live token, an approval or a denial cannot be forgotten.
  PERFORM pg_temp.console(uid);
  PERFORM pg_temp.same('forget one with limits', context.forget_agent(aid)::text, 'false');
  PERFORM context.set_agent_access(aid, 6, false, 'edit', '{}', '{}');
  PERFORM pg_temp.same('forget one with a live token', context.forget_agent(aid)::text, 'false');
  RESET ROLE;
  UPDATE context.agent_scopes SET expires_at = now() - interval '1 second';
  SET LOCAL ROLE myctx_user;
  PERFORM pg_temp.sensitive(scan);
  PERFORM set_config('myctx.agent_id', aid, true), set_config('myctx.scopes', 'vault:read', true);
  SELECT question_id INTO STRICT question FROM context.ask_access(ARRAY[scan], NULL);
  PERFORM pg_temp.console(uid);
  PERFORM context.answer_question(question);
  PERFORM pg_temp.same('forget one with a denial', context.forget_agent(aid)::text, 'false');
  PERFORM context.end_denials(aid);
  -- A denied request keeps it too. One that nobody can answer any more does not.
  RESET ROLE;
  INSERT INTO context.action_requests (user_id, agent_id, access_revision, action, records, denied_at)
    VALUES (uid, aid, 0, '{"do":"leave"}', '{}', now()) RETURNING id INTO question;
  SET LOCAL ROLE myctx_user;
  PERFORM pg_temp.same('forget one with a denied request', context.forget_agent(aid)::text, 'false');
  RESET ROLE;
  UPDATE context.action_requests SET denied_at = NULL, access_revision = g.access_revision
    FROM context.agents g WHERE id = question AND g.user_id = uid AND g.agent_id = aid;
  SET LOCAL ROLE myctx_user;
  PERFORM pg_temp.same('forget one with an open request', context.forget_agent(aid)::text, 'false');
  RESET ROLE;
  UPDATE context.action_requests SET done_at = now() WHERE id = question;
  SET LOCAL ROLE myctx_user;
  PERFORM pg_temp.same('offer to forget one with a done request', context.can_forget_agent(aid)::text, 'true');
  RESET ROLE;
  UPDATE context.action_requests SET done_at = NULL, access_revision = 0 WHERE id = question;
  SET LOCAL ROLE myctx_user;
  PERFORM pg_temp.same('offer to forget it', context.can_forget_agent(aid)::text, 'true');
  PERFORM pg_temp.same('forget it', context.forget_agent(aid)::text, 'true');
  -- New assistants can start with nothing.
  PERFORM pg_temp.same('limit new ones', context.limit_new_agents(true)::text, 'true');
  PERFORM pg_temp.assistant(uid, 'newcomer');
  PERFORM pg_temp.same('a new assistant', pg_temp.sees(), NULL);

  -- "Use connected accounts" starts off. It does not go with a selection, and only the person turns it on.
  PERFORM pg_temp.console(uid);
  PERFORM context.limit_new_agents(false);
  PERFORM pg_temp.assistant(uid, 'reader');
  aid := current_setting('myctx.agent_id');
  FOR item IN SELECT * FROM (VALUES
      ('at first', NULL::boolean, NULL::boolean, true, 'f'), ('with a selection', true, true, false, 'f'), ('on', false, true, true, 't'),
      ('without a new value', false, NULL, true, 't'), ('off', false, false, true, 'f'), ('on again', false, true, true, 't'),
      ('then a selection', true, NULL, true, 'f'), ('no selection any more', false, NULL, true, 'f')
    ) x (what, limited, connected_accounts, saved, now) LOOP
    PERFORM pg_temp.console(uid);
    IF item.limited IS NOT NULL THEN
      SELECT access_revision INTO revision FROM context.agents WHERE agent_id = aid;
      PERFORM pg_temp.same(item.what || ': saved',
        context.set_agent_access(aid, revision, item.limited, 'read', NULL, NULL, item.connected_accounts)::text, item.saved::text);
    END IF;
    PERFORM pg_temp.assistant(uid, 'reader');
    PERFORM pg_temp.same(item.what, context.may_use_connected_accounts()::text, CASE item.now WHEN 't' THEN 'true' ELSE 'false' END);
  END LOOP;
  PERFORM pg_temp.same('"Use passwords" with it', context.may_use_passwords()::text, 'false');
  PERFORM pg_temp.same('an assistant turns it on itself',
    context.set_agent_access(aid, revision + 1, false, 'read', NULL, NULL, true)::text, 'false');
  -- Apps that cannot be identified share one entry. Their other settings still work.
  PERFORM pg_temp.assistant(uid, 'external-as');
  aid := current_setting('myctx.agent_id');
  PERFORM pg_temp.console(uid);
  PERFORM pg_temp.same('on for unidentified apps', context.set_agent_access(aid, 0, false, 'read', NULL, NULL, true)::text, 'false');
  PERFORM pg_temp.same('off for unidentified apps', context.set_agent_access(aid, 0, false, 'read', NULL, NULL, false)::text, 'true');
  PERFORM pg_temp.same('passwords for unidentified apps', context.set_agent_access(aid, 1, false, 'read', NULL, NULL, NULL, true)::text, 'false');

  -- "Use passwords" works the same way, and neither switch turns on the other.
  PERFORM pg_temp.assistant(uid, 'finder');
  aid := current_setting('myctx.agent_id');
  FOR item IN SELECT * FROM (VALUES
      (0, 'with a selection', true, true, false, 'false'), (0, 'on', false, true, true, 'true'),
      (1, 'without a new value', false, NULL, true, 'true'), (2, 'off', false, false, true, 'false'),
      (3, 'on again', false, true, true, 'true'), (4, 'then a selection', true, NULL, true, 'false'),
      (5, 'no selection any more', false, NULL, true, 'false'), (6, 'on for the last time', false, true, true, 'true')
    ) x (rev, what, limited, passwords, saved, now) LOOP
    PERFORM pg_temp.console(uid);
    PERFORM pg_temp.same('passwords ' || item.what || ': saved',
      context.set_agent_access(aid, item.rev, item.limited, 'read', NULL, NULL, NULL, item.passwords)::text, item.saved::text);
    PERFORM pg_temp.assistant(uid, 'finder');
    PERFORM pg_temp.same('passwords ' || item.what, context.may_use_passwords()::text, item.now);
    PERFORM pg_temp.same('connected accounts with passwords ' || item.what, context.may_use_connected_accounts()::text, 'false');
  END LOOP;
  PERFORM set_config('myctx.scopes', 'vault:read,vault:write', true);
  PERFORM pg_temp.same('passwords with a sign-in for files', context.may_use_passwords()::text, 'false');

  -- The person, the sync, and a caller without a scope for documents.
  PERFORM pg_temp.console(uid);
  PERFORM pg_temp.same('the person', context.may_use_connected_accounts()::text, 'true');
  PERFORM set_config('myctx.scopes', 'context:read,context:write,vault:read,vault:write', true), set_config('myctx.caller', 'background', true);
  PERFORM pg_temp.same('the sync', context.may_use_connected_accounts()::text, 'true');
  PERFORM pg_temp.same('the sync and passwords', context.may_use_passwords()::text, 'false');
  PERFORM set_config('myctx.scopes', 'vault:read', true);
  PERFORM pg_temp.same('a scope for files', context.may_use_connected_accounts()::text, 'false');
END;
$$;
ROLLBACK;

-- Who can open a record learns if a circle on it is in use, also if they are not in the circle. Nobody else does.
BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/blob.sql
INSERT INTO context.users (username) VALUES ('ac_mom'), ('ac_dad'), ('ac_lee');

DO $$
DECLARE
  mom uuid := context.resolve_user_id('ac_mom');
  dad uuid := context.resolve_user_id('ac_dad');
  lee uuid := context.resolve_user_id('ac_lee');
  doc uuid;
  other uuid;
  file uuid;
  attempt record;
BEGIN
  INSERT INTO context.agents (user_id, agent_id, default_name, selected_only) VALUES
    (mom, repeat('a', 64), 'Helper', true), (mom, repeat('b', 64), 'All', false), (dad, repeat('c', 64), 'Band', true);
  PERFORM set_config('myctx.scopes', 'console:full', true), set_config('myctx.user_id', mom::text, true);
  SET LOCAL ROLE myctx_request;
  doc := context.add_record('document', 'ac_mom', 'Song');
  other := context.add_record('document', 'ac_mom', 'List');
  file := context.add_record('file', 'ac_mom', 'song.txt', p_mime => 'text/plain', p_checksum => pg_temp.blob('song'));
  INSERT INTO context.record_members (record_id, user_id, role) VALUES (doc, dad, 'owner'), (file, dad, 'owner');
  PERFORM set_config('myctx.user_id', dad::text, true);
  INSERT INTO context.circles (name) VALUES ('ac_band');
  INSERT INTO context.record_circles (record_id, circle, access) VALUES (doc, 'ac_band', 'read'), (file, 'ac_band', 'read');
  RESET ROLE;
  INSERT INTO context.agent_records (user_id, agent_id, record_id) VALUES (mom, repeat('a', 64), doc);
  INSERT INTO context.agent_circles (user_id, agent_id, circle) VALUES (dad, repeat('c', 64), 'ac_band');

  FOR attempt IN SELECT * FROM (VALUES
    (mom, 'console:full', '', doc, true),
    (mom, 'console:full', '', file, true),
    (dad, 'console:full', '', doc, true),
    -- The circle is not on this one.
    (mom, 'console:full', '', other, false),
    (lee, 'console:full', '', doc, false),
    (mom, 'vault:read', '', doc, false),
    -- It finds the file, but may not know about circles.
    (mom, 'vault:read', '', file, false),
    (mom, 'context:read', repeat('b', 64), doc, true),
    (dad, 'context:read', repeat('c', 64), doc, true),
    -- The person did not select the circle for this assistant.
    (mom, 'context:read', repeat('a', 64), doc, false)
  ) a (caller, scopes, agent, record_id, expected) LOOP
    PERFORM set_config('myctx.user_id', attempt.caller::text, true), set_config('myctx.scopes', attempt.scopes, true),
      set_config('myctx.agent_id', attempt.agent, true);
    SET LOCAL ROLE myctx_request;
    IF context.circle_opens_record('ac_band', attempt.record_id) IS DISTINCT FROM attempt.expected THEN
      RAISE EXCEPTION 'FAIL: %', attempt;
    END IF;
    IF attempt.record_id = file AND context.my_record_access(file) < 1 THEN
      RAISE EXCEPTION 'FAIL: cannot find the file with %', attempt.scopes;
    END IF;
    RESET ROLE;
  END LOOP;

  UPDATE context.circles SET archived_at = now() WHERE name = 'ac_band';
  -- Nothing else opens the document for the assistant with this circle.
  INSERT INTO context.agent_records (user_id, agent_id, record_id) VALUES (dad, repeat('c', 64), doc);
  PERFORM set_config('myctx.scopes', 'context:read', true);
  SET LOCAL ROLE myctx_request;
  FOR attempt IN SELECT * FROM (VALUES (mom, ''), (mom, repeat('b', 64)), (dad, repeat('c', 64))) a (caller, agent) LOOP
    PERFORM set_config('myctx.user_id', attempt.caller::text, true), set_config('myctx.agent_id', attempt.agent, true);
    IF context.my_record_access(doc) < 1 THEN RAISE EXCEPTION 'FAIL: cannot find the document: %', attempt; END IF;
    IF context.circle_opens_record('ac_band', doc) THEN RAISE EXCEPTION 'FAIL: an archived circle opens nothing: %', attempt; END IF;
  END LOOP;
END $$;
ROLLBACK;

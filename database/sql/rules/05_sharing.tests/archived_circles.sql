-- Who can open a record learns if a circle on it is in use, also if they are not in the circle. Nobody else does.
BEGIN;
\ir ../../helpers/records.sql
INSERT INTO context.users (username) VALUES ('ac_mom'), ('ac_dad'), ('ac_lee');

DO $$
DECLARE
  mom uuid := context.resolve_user_id('ac_mom');
  dad uuid := context.resolve_user_id('ac_dad');
  lee uuid := context.resolve_user_id('ac_lee');
  doc uuid;
  other uuid;
  attempt record;
BEGIN
  INSERT INTO context.agents (user_id, agent_id, default_name, selected_only) VALUES (mom, repeat('a', 64), 'Helper', true);
  PERFORM set_config('myctx.scopes', 'console:full', true), set_config('myctx.user_id', mom::text, true);
  SET LOCAL ROLE myctx_user;
  doc := context.add_record('document', 'ac_mom', 'Song');
  other := context.add_record('document', 'ac_mom', 'List');
  INSERT INTO context.record_members (record_id, user_id, role) VALUES (doc, dad, 'owner');
  PERFORM set_config('myctx.user_id', dad::text, true);
  INSERT INTO context.circles (name) VALUES ('ac_band');
  INSERT INTO context.record_circles (record_id, circle, access) VALUES (doc, 'ac_band', 'read');
  RESET ROLE;
  INSERT INTO context.agent_records (user_id, agent_id, record_id) VALUES (mom, repeat('a', 64), doc);

  FOR attempt IN SELECT * FROM (VALUES
    (mom, 'console:full', '', doc, true),
    (dad, 'console:full', '', doc, true),
    -- The circle is not on this one.
    (mom, 'console:full', '', other, false),
    (lee, 'console:full', '', doc, false),
    (mom, 'vault:read', '', doc, false),
    -- The person did not select the circle for this assistant.
    (mom, 'context:read', repeat('a', 64), doc, false)
  ) a (caller, scopes, agent, record_id, expected) LOOP
    PERFORM set_config('myctx.user_id', attempt.caller::text, true), set_config('myctx.scopes', attempt.scopes, true),
      set_config('myctx.agent_id', attempt.agent, true);
    SET LOCAL ROLE myctx_user;
    IF context.circle_opens_record('ac_band', attempt.record_id) IS DISTINCT FROM attempt.expected THEN
      RAISE EXCEPTION 'FAIL: %', attempt;
    END IF;
    RESET ROLE;
  END LOOP;

  UPDATE context.circles SET archived_at = now() WHERE name = 'ac_band';
  PERFORM set_config('myctx.user_id', mom::text, true), set_config('myctx.scopes', 'console:full', true), set_config('myctx.agent_id', '', true);
  SET LOCAL ROLE myctx_user;
  IF context.circle_opens_record('ac_band', doc) THEN RAISE EXCEPTION 'FAIL: an archived circle opens nothing'; END IF;
END $$;
ROLLBACK;

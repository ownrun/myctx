-- Who joins a circle can open its records, so an assistant opens a circle only with the level Edit.
BEGIN;
\ir ../../helpers/assistants.sql
\ir ../../helpers/records.sql

INSERT INTO context.users (username) VALUES ('ca_mom'), ('ca_dad'), ('ca_lee'), ('ca_harvey');

DO $$
DECLARE
  mom uuid := context.resolve_user_id('ca_mom');
  dad uuid := context.resolve_user_id('ca_dad');
  lee uuid := context.resolve_user_id('ca_lee');
  harvey uuid := context.resolve_user_id('ca_harvey');
  scopes text;
  state text;
  change record;
  locker uuid;
  app text;
  allowed text;
  expected text;
BEGIN
  SET LOCAL ROLE myctx_request;
  PERFORM pg_temp.console(mom);
  INSERT INTO context.circles (name) VALUES ('ca_home');
  INSERT INTO context.circle_members (circle, user_id, role) VALUES ('ca_home', dad, 'read'), ('ca_home', harvey, 'read');
  INSERT INTO context.circles (name, auto_co_own) VALUES ('ca_joint', true);
  INSERT INTO context.circle_members (circle, user_id, role) VALUES ('ca_joint', harvey, 'owner');
  PERFORM pg_temp.assistant(mom, 'app');
  app := current_setting('myctx.agent_id');

  FOREACH allowed IN ARRAY ARRAY['find', 'read', 'edit'] LOOP
    PERFORM pg_temp.console(mom);
    PERFORM context.set_agent_access(app, access_revision, false, allowed, '{}', '{}')
      FROM context.agents WHERE agent_id = app;
    PERFORM pg_temp.assistant(mom, 'app');
    expected := CASE WHEN allowed = 'edit' THEN 'allowed' ELSE '42501' END;
    PERFORM pg_temp.same('invite with ' || allowed,
      pg_temp.refusal(format('INSERT INTO context.circle_members (circle, user_id, role) VALUES (''ca_home'', %L, ''read'')', lee)),
      expected);
    -- A policy hides the rows of an update.
    UPDATE context.circle_members SET role = 'write' WHERE circle = 'ca_home' AND user_id = dad;
    PERFORM pg_temp.same('change a role with ' || allowed, FOUND::text, (expected = 'allowed')::text);
    UPDATE context.circles SET description = 'Ours' WHERE name = 'ca_home';
    PERFORM pg_temp.same('change the circle with ' || allowed, FOUND::text, (expected = 'allowed')::text);
    -- Only the person removes somebody. Below the level Edit an assistant does not even find the row.
    PERFORM pg_temp.same('remove a member with ' || allowed,
      pg_temp.refusal(format('DELETE FROM context.circle_members WHERE circle = ''ca_home'' AND user_id = %L', harvey)),
      CASE allowed WHEN 'edit' THEN '42501' ELSE 'allowed' END);
  END LOOP;
  PERFORM pg_temp.console(mom);
  PERFORM pg_temp.same('nobody was removed', (SELECT count(*)::text FROM context.circle_members WHERE circle = 'ca_home' AND user_id = harvey), '1');
  DELETE FROM context.circle_members WHERE circle = 'ca_home' AND user_id = harvey;

  -- The sign-in must allow it for both kinds too.
  FOREACH scopes IN ARRAY ARRAY['context:read,context:write,vault:read,vault:write',
    'context:read,context:write,vault:read,sharing:write', 'context:read,vault:read,vault:write,sharing:write'] LOOP
    PERFORM pg_temp.assistant(mom, 'app', scopes);
    UPDATE context.circles SET description = '' WHERE name = 'ca_home';
    PERFORM pg_temp.same('change the circle with ' || scopes, FOUND::text, 'false');
    PERFORM pg_temp.same('invite with ' || scopes,
      pg_temp.refusal(format('INSERT INTO context.circle_members (circle, user_id, role) VALUES (''ca_home'', %L, ''read'')', harvey)),
      '42501');
    DELETE FROM context.circle_members WHERE circle = 'ca_home' AND user_id = lee;
    PERFORM pg_temp.same('remove a member with ' || scopes, FOUND::text, 'false');
  END LOOP;

  -- The person decides about owners, joint ownership and who goes. With a sensitive record in the circle, in use or
  -- archived, they also decide who joins and if it comes back. Other roles change without them.
  FOREACH state IN ARRAY ARRAY['ordinary', 'sensitive', 'archived'] LOOP
    PERFORM pg_temp.console(mom);
    IF state = 'sensitive' THEN
      locker := context.add_record('document', 'ca_home', 'Locker', 'Code 1234');
      PERFORM pg_temp.sensitive(locker);
    ELSIF state = 'archived' THEN
      UPDATE context.records SET archived_at = now() WHERE id = locker;
    END IF;
    FOREACH app IN ARRAY ARRAY['', 'app'] LOOP
      IF app = '' THEN PERFORM pg_temp.console(mom); ELSE PERFORM pg_temp.assistant(mom, app); END IF;
      FOR change IN SELECT * FROM (VALUES
          ('invite', format('INSERT INTO context.circle_members (circle, user_id, role) VALUES (''ca_home'', %L, ''write'')', harvey), 'person_required if sensitive'),
          ('invite an owner', format('INSERT INTO context.circle_members (circle, user_id, role) VALUES (''ca_home'', %L, ''owner'')', harvey), 'person_required'),
          ('make an owner', format('UPDATE context.circle_members SET role = ''owner'' WHERE circle = ''ca_home'' AND user_id = %L', dad), 'person_required'),
          ('let a reader write', format('UPDATE context.circle_members SET role = ''write'' WHERE circle = ''ca_home'' AND user_id = %L', lee), 'allowed'),
          ('lower a role', format('UPDATE context.circle_members SET role = ''read'' WHERE circle = ''ca_home'' AND user_id = %L', dad), 'allowed'),
          ('remove a member', format('DELETE FROM context.circle_members WHERE circle = ''ca_home'' AND user_id = %L', lee), 'person_required'),
          ('turn joint ownership on', 'UPDATE context.circles SET auto_co_own = true WHERE name = ''ca_home''', 'person_required'),
          ('leave it off', 'UPDATE context.circles SET auto_co_own = false, description = ''Us'' WHERE name = ''ca_home''', 'allowed'),
          ('turn it off', 'UPDATE context.circles SET auto_co_own = false WHERE name = ''ca_joint''', 'allowed'),
          ('leave it on', 'UPDATE context.circles SET auto_co_own = true, description = ''Us'' WHERE name = ''ca_joint''', 'allowed'),
          ('step down', format('UPDATE context.circle_members SET role = ''write'' WHERE circle = ''ca_joint'' AND user_id = %L', mom), 'person_required'),
          ('archive', 'UPDATE context.circles SET archived_at = now() WHERE name = ''ca_home''', 'allowed')
        ) c (what, statement, expected) LOOP
        PERFORM pg_temp.same(concat_ws(' ', change.what, state, app), pg_temp.attempt(change.statement), CASE
          WHEN app = '' THEN 'allowed'
          WHEN change.expected = 'person_required if sensitive' THEN CASE state WHEN 'ordinary' THEN 'allowed' ELSE 'person_required' END
          ELSE change.expected END);
      END LOOP;
    END LOOP;
    UPDATE context.circles SET archived_at = now() WHERE name = 'ca_home';
    PERFORM pg_temp.same('restore ' || state, pg_temp.attempt('UPDATE context.circles SET archived_at = NULL WHERE name = ''ca_home'''),
      CASE state WHEN 'ordinary' THEN 'allowed' ELSE 'person_required' END);
    PERFORM pg_temp.console(mom);
    UPDATE context.circles SET archived_at = NULL WHERE name = 'ca_home';
  END LOOP;
  PERFORM pg_temp.console(mom);
  DELETE FROM context.circle_members WHERE circle = 'ca_home' AND user_id = lee;
  PERFORM pg_temp.same('a person removes a member', FOUND::text, 'true');
  UPDATE context.circle_members SET role = 'owner' WHERE circle = 'ca_home' AND user_id = dad;
  PERFORM pg_temp.same('a person makes an owner', FOUND::text, 'true');

  -- Only the person leaves. Below the level Edit an assistant does not even find the row to delete.
  PERFORM pg_temp.assistant(dad, 'finder');
  app := current_setting('myctx.agent_id');
  FOREACH allowed IN ARRAY ARRAY['find', 'read', 'edit'] LOOP
    PERFORM pg_temp.console(dad);
    PERFORM context.set_agent_access(app, access_revision, false, allowed, '{}', '{}') FROM context.agents WHERE agent_id = app;
    PERFORM pg_temp.assistant(dad, 'finder');
    IF allowed <> 'edit' THEN
      PERFORM pg_temp.same('create with ' || allowed, pg_temp.refusal('INSERT INTO context.circles (name) VALUES (''ca_new'')'), '42501');
    END IF;
    PERFORM pg_temp.assistant(dad, 'finder', 'context:read,sharing:write');
    PERFORM pg_temp.same('leave with ' || allowed, pg_temp.refusal(format('DELETE FROM context.circle_members WHERE circle = ''ca_home'' AND user_id = %L', dad)),
      CASE allowed WHEN 'edit' THEN '42501' ELSE 'allowed' END);
    PERFORM pg_temp.same('still in it with ' || allowed, context.my_circle_member_exists('ca_home')::text, 'true');
  END LOOP;
  -- An assistant that the server does not know has no level.
  PERFORM pg_temp.console(dad);
  INSERT INTO context.circles (name) VALUES ('ca_garden');
  INSERT INTO context.circle_members (circle, user_id, role) VALUES ('ca_garden', mom, 'read');
  PERFORM pg_temp.assistant(mom, 'app');
  PERFORM set_config('myctx.agent_id', repeat('0', 64), true);
  DELETE FROM context.circle_members WHERE circle = 'ca_garden' AND user_id = mom;
  PERFORM pg_temp.same('an unknown assistant', concat_ws(' ', FOUND, context.agent_level()), 'f 0');
  PERFORM pg_temp.console(mom);
  PERFORM pg_temp.same('without an assistant', context.agent_level()::text, '3');
  PERFORM pg_temp.assistant(mom, 'app');
  PERFORM pg_temp.same('create with the level Edit', pg_temp.refusal('INSERT INTO context.circles (name) VALUES (''ca_new'')'), 'allowed');
END $$;

ROLLBACK;

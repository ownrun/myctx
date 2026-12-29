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
  app text;
  allowed text;
  expected text;
BEGIN
  SET LOCAL ROLE myctx_user;
  PERFORM pg_temp.console(mom);
  INSERT INTO context.circles (name) VALUES ('ca_home');
  INSERT INTO context.circle_members (circle, user_id, role) VALUES ('ca_home', dad, 'read'), ('ca_home', harvey, 'read');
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
    UPDATE context.circles SET auto_co_own = true WHERE name = 'ca_home';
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
    UPDATE context.circles SET auto_co_own = false WHERE name = 'ca_home';
    PERFORM pg_temp.same('change the circle with ' || scopes, FOUND::text, 'false');
    PERFORM pg_temp.same('invite with ' || scopes,
      pg_temp.refusal(format('INSERT INTO context.circle_members (circle, user_id, role) VALUES (''ca_home'', %L, ''read'')', harvey)),
      '42501');
    DELETE FROM context.circle_members WHERE circle = 'ca_home' AND user_id = lee;
    PERFORM pg_temp.same('remove a member with ' || scopes, FOUND::text, 'false');
  END LOOP;

  -- With a sensitive record in the circle, the assistant gives nobody more rights. It can lower a role.
  PERFORM pg_temp.console(mom);
  PERFORM pg_temp.sensitive(context.add_record('document', 'ca_home', 'Locker', 'Code 1234'));
  PERFORM pg_temp.assistant(mom, 'app');
  PERFORM pg_temp.same('invite to a sensitive record',
    pg_temp.refusal(format('INSERT INTO context.circle_members (circle, user_id, role) VALUES (''ca_home'', %L, ''read'')', harvey)), '42501');
  PERFORM pg_temp.same('make an owner', pg_temp.refusal(format('UPDATE context.circle_members SET role = ''owner'' WHERE user_id = %L', dad)), '42501');
  PERFORM pg_temp.same('let a reader write', pg_temp.refusal(format('UPDATE context.circle_members SET role = ''write'' WHERE user_id = %L', lee)), '42501');
  UPDATE context.circle_members SET role = 'read' WHERE circle = 'ca_home' AND user_id = dad;
  PERFORM pg_temp.same('lower a role', FOUND::text, 'true');
  PERFORM pg_temp.same('remove a member', pg_temp.refusal(format('DELETE FROM context.circle_members WHERE circle = ''ca_home'' AND user_id = %L', lee)), '42501');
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

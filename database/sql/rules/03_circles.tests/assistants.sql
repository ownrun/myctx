-- Who joins a circle can open its records, so an assistant opens a circle only with the level Edit.
BEGIN;
\ir ../../helpers/assistants.sql

INSERT INTO context.users (username) VALUES ('ca_mom'), ('ca_dad'), ('ca_lee');

DO $$
DECLARE
  mom uuid := context.resolve_user_id('ca_mom');
  dad uuid := context.resolve_user_id('ca_dad');
  lee uuid := context.resolve_user_id('ca_lee');
  app text;
  levels text[];
  expected text;
BEGIN
  SET LOCAL ROLE myctx_user;
  PERFORM pg_temp.console(mom);
  INSERT INTO context.circles (name) VALUES ('ca_home');
  INSERT INTO context.circle_members (circle, user_id, role) VALUES ('ca_home', dad, 'read');
  PERFORM pg_temp.assistant(mom, 'app');
  app := current_setting('myctx.agent_id');

  FOREACH levels SLICE 1 IN ARRAY ARRAY[['find', 'find'], ['read', 'read'], ['edit', 'find'], ['find', 'edit'], ['edit', 'edit']] LOOP
    PERFORM pg_temp.console(mom);
    PERFORM context.set_agent_access(app, access_revision, false, levels[1], levels[2], '{}', '{}')
      FROM context.agents WHERE agent_id = app;
    PERFORM pg_temp.assistant(mom, 'app');
    expected := CASE WHEN levels = '{edit,edit}' THEN 'allowed' ELSE '42501' END;
    PERFORM pg_temp.same('invite with ' || levels::text,
      pg_temp.refusal(format('INSERT INTO context.circle_members (circle, user_id, role) VALUES (''ca_home'', %L, ''read'')', lee)),
      expected);
    -- A policy hides the rows of an update.
    UPDATE context.circle_members SET role = 'write' WHERE circle = 'ca_home' AND user_id = dad;
    PERFORM pg_temp.same('change a role with ' || levels::text, FOUND::text, (expected = 'allowed')::text);
    UPDATE context.circles SET auto_co_own = true WHERE name = 'ca_home';
    PERFORM pg_temp.same('change the circle with ' || levels::text, FOUND::text, (expected = 'allowed')::text);
  END LOOP;

  PERFORM pg_temp.assistant(mom, 'app', 'context:read,context:write,vault:read,vault:write');
  UPDATE context.circles SET auto_co_own = false WHERE name = 'ca_home';
  PERFORM pg_temp.same('change the circle without sharing:write', FOUND::text, 'false');
END $$;

ROLLBACK;

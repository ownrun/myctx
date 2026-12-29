-- An assistant cannot open a circle with a sensitive record to more people. A person can.
BEGIN;
\ir ../../helpers/assistants.sql
\ir ../../helpers/records.sql
\ir ../../helpers/blob.sql

INSERT INTO context.users (username) VALUES ('ci_mom'), ('ci_dad'), ('ci_lee');

DO $$
DECLARE
  mom uuid := context.resolve_user_id('ci_mom');
  dad uuid := context.resolve_user_id('ci_dad');
  lee uuid := context.resolve_user_id('ci_lee');
  app text;
  kind text;
  item uuid;
  invite text := format('INSERT INTO context.circle_members (circle, user_id, role) VALUES (''ci_home'', %L, ''read'')', lee);
  restore text := 'UPDATE context.circles SET archived_at = NULL WHERE name = ''ci_home''';
BEGIN
  SET LOCAL ROLE myctx_user;
  PERFORM pg_temp.console(mom);
  INSERT INTO context.circles (name) VALUES ('ci_home');
  INSERT INTO context.circle_members (circle, user_id, role) VALUES ('ci_home', dad, 'write');
  PERFORM pg_temp.assistant(mom, 'app');
  app := current_setting('myctx.agent_id');
  PERFORM pg_temp.console(mom);
  PERFORM context.set_agent_access(app, access_revision, false, 'edit', 'edit', '{}', '{}')
    FROM context.agents WHERE agent_id = app;

  FOREACH kind IN ARRAY ARRAY['document', 'file'] LOOP
    -- The record belongs to another member, so the owner of the circle cannot see all of them.
    PERFORM pg_temp.console(dad);
    item := CASE kind
      WHEN 'document' THEN context.add_record('document', 'ci_dad', 'Locker', 'Code')
      ELSE context.add_record('file', 'ci_dad', 'code.txt', p_mime => 'text/plain', p_checksum => pg_temp.blob('1234'))
    END;
    INSERT INTO context.record_circles (record_id, circle, access) VALUES (item, 'ci_home', 'read');

    PERFORM pg_temp.assistant(mom, 'app');
    PERFORM pg_temp.same('invite with an ordinary ' || kind, pg_temp.refusal(invite), 'allowed');
    UPDATE context.circles SET archived_at = now() WHERE name = 'ci_home';
    PERFORM pg_temp.same('restore with an ordinary ' || kind, pg_temp.refusal(restore), 'allowed');
    DELETE FROM context.circle_members WHERE circle = 'ci_home' AND user_id = lee;
    PERFORM pg_temp.same('remove a member', FOUND::text, 'true');

    PERFORM pg_temp.console(dad);
    PERFORM pg_temp.sensitive(item);
    PERFORM pg_temp.assistant(mom, 'app');
    PERFORM pg_temp.same('invite with a sensitive ' || kind, pg_temp.refusal(invite), '42501');
    UPDATE context.circles SET description = kind, archived_at = now() WHERE name = 'ci_home';
    PERFORM pg_temp.same('archive with a sensitive ' || kind, FOUND::text, 'true');
    UPDATE context.circles SET description = 'Home' WHERE name = 'ci_home';
    PERFORM pg_temp.same('describe with a sensitive ' || kind, FOUND::text, 'true');
    PERFORM pg_temp.same('restore with a sensitive ' || kind, pg_temp.refusal(restore), '42501');

    PERFORM pg_temp.console(mom);
    PERFORM pg_temp.same('a person restores with a sensitive ' || kind, pg_temp.refusal(restore), 'allowed');
    PERFORM pg_temp.same('a person invites with a sensitive ' || kind, pg_temp.refusal(invite), 'allowed');
    DELETE FROM context.circle_members WHERE circle = 'ci_home' AND user_id = lee;
    PERFORM pg_temp.console(dad);
    DELETE FROM context.record_circles WHERE record_id = item;
  END LOOP;
END $$;

ROLLBACK;

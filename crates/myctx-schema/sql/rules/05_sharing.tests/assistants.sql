-- What an assistant does at once when it shares a record, and what it leaves to the person: a new owner, stepping down,
-- leaving, taking out what the person does not own, and opening something sensitive to more people.
BEGIN;
\ir ../../helpers/assistants.sql
\ir ../../helpers/records.sql
\ir ../../helpers/blob.sql

INSERT INTO context.users (username) VALUES ('as_mom'), ('as_dad'), ('as_lee'), ('as_harvey');

DO $$
DECLARE
  mom uuid := context.resolve_user_id('as_mom');
  dad uuid := context.resolve_user_id('as_dad');
  lee uuid := context.resolve_user_id('as_lee');
  harvey uuid := context.resolve_user_id('as_harvey');
  app text;
  helper text;
  kind text;
  is_sensitive boolean;
  ours uuid;
  dads uuid;
  lees uuid;
  change record;
BEGIN
  SET LOCAL ROLE myctx_request;
  PERFORM pg_temp.console(mom);
  INSERT INTO context.circles (name, auto_co_own) VALUES ('as_home', false), ('as_joint', true), ('as_shown', true);
  INSERT INTO context.circle_members (circle, user_id, role) VALUES
    ('as_home', lee, 'write'), ('as_joint', dad, 'owner'), ('as_shown', dad, 'owner');
  PERFORM pg_temp.assistant(mom, 'app');
  app := current_setting('myctx.agent_id');

  FOREACH kind IN ARRAY ARRAY['document', 'file'] LOOP
    PERFORM pg_temp.console(lee);
    lees := context.add_record(kind, 'as_lee', 'Lees', p_mime => CASE kind WHEN 'file' THEN 'text/plain' END,
      p_checksum => CASE kind WHEN 'file' THEN pg_temp.blob('lees') END);
    INSERT INTO context.record_circles (record_id, circle, access) VALUES (lees, 'as_home', 'read');
    PERFORM pg_temp.console(mom);
    -- Ours has a second owner and a reader. Dads belongs to an owner of the circle with joint ownership too.
    ours := context.add_record(kind, 'as_mom', 'Ours', p_mime => CASE kind WHEN 'file' THEN 'text/plain' END,
      p_checksum => CASE kind WHEN 'file' THEN pg_temp.blob('ours') END);
    dads := context.add_record(kind, 'as_mom', 'Dads', p_mime => CASE kind WHEN 'file' THEN 'text/plain' END,
      p_checksum => CASE kind WHEN 'file' THEN pg_temp.blob('dads') END);
    INSERT INTO context.record_members (record_id, user_id, role) VALUES (ours, lee, 'owner'), (ours, harvey, 'read'), (dads, dad, 'owner');
    INSERT INTO context.record_circles (record_id, circle, access) VALUES (ours, 'as_shown', 'read');
    -- This test is one transaction, and a record of the same transaction counts as new.
    RESET ROLE;
    SET LOCAL session_replication_role = replica;
    UPDATE context.records SET created_at = created_at - interval '1 minute' WHERE id IN (ours, dads, lees);
    SET LOCAL session_replication_role = origin;
    SET LOCAL ROLE myctx_request;

    FOREACH is_sensitive IN ARRAY ARRAY[false, true] LOOP
      PERFORM pg_temp.console(lee);
      PERFORM pg_temp.sensitive(lees, is_sensitive);
      PERFORM pg_temp.console(mom);
      PERFORM pg_temp.sensitive(ours, is_sensitive), pg_temp.sensitive(dads, is_sensitive);
      FOREACH helper IN ARRAY ARRAY['', 'edit', 'read'] LOOP
        PERFORM pg_temp.console(mom);
        IF helper <> '' THEN
          PERFORM context.set_agent_access(app, access_revision, false, helper, '{}', '{}') FROM context.agents WHERE agent_id = app;
          PERFORM pg_temp.assistant(mom, 'app');
        END IF;
        FOR change IN SELECT * FROM (VALUES
          ('share', format('INSERT INTO context.record_members (record_id, user_id, role) VALUES (%L, %L, ''write'')', ours, dad), 'allowed', 'person_required'),
          ('share as an owner', format('INSERT INTO context.record_members (record_id, user_id, role) VALUES (%L, %L, ''owner'')', ours, dad), 'person_required', 'person_required'),
          ('let a reader write', format('UPDATE context.record_members SET role = ''write'' WHERE record_id = %L AND user_id = %L', ours, harvey), 'allowed', 'allowed'),
          ('make a reader an owner', format('UPDATE context.record_members SET role = ''owner'' WHERE record_id = %L AND user_id = %L', ours, harvey), 'person_required', 'person_required'),
          ('stop sharing', format('DELETE FROM context.record_members WHERE record_id = %L AND user_id = %L', ours, harvey), 'allowed', 'allowed'),
          ('step down', format('UPDATE context.record_members SET role = ''write'' WHERE record_id = %L AND user_id = %L', ours, mom), 'person_required', 'person_required'),
          ('leave', format('DELETE FROM context.record_members WHERE record_id = %L AND user_id = %L', ours, mom), 'person_required', 'person_required'),
          ('share with a circle', format('INSERT INTO context.record_circles (record_id, circle, access) VALUES (%L, ''as_home'', ''write'')', ours), 'allowed', 'person_required'),
          ('read in a circle with joint ownership', format('INSERT INTO context.record_circles (record_id, circle, access) VALUES (%L, ''as_joint'', ''read'')', ours), 'allowed', 'person_required'),
          ('write there', format('INSERT INTO context.record_circles (record_id, circle, access) VALUES (%L, ''as_joint'', ''write'')', ours), 'person_required', 'person_required'),
          ('write there if all its owners are owners', format('INSERT INTO context.record_circles (record_id, circle, access) VALUES (%L, ''as_joint'', ''write'')', dads), 'allowed', 'person_required'),
          ('let a circle write', format('UPDATE context.record_circles SET access = ''write'' WHERE record_id = %L AND circle = ''as_shown''', ours), 'allowed', 'allowed'),
          ('take it out', format('DELETE FROM context.record_circles WHERE record_id = %L AND circle = ''as_shown''', ours), 'allowed', 'allowed'),
          ('take out what is not hers', format('DELETE FROM context.record_circles WHERE record_id = %L AND circle = ''as_home''', lees), 'person_required', 'person_required'),
          ('move', format('UPDATE context.records SET space = ''as_home'' WHERE id = %L', ours), 'allowed', 'person_required'),
          ('move to a circle with joint ownership', format('UPDATE context.records SET space = ''as_joint'' WHERE id = %L', ours), 'person_required', 'person_required'),
          ('move there if all its owners are owners', format('UPDATE context.records SET space = ''as_joint'' WHERE id = %L', dads), 'allowed', 'person_required')
        ) c (what, statement, ordinary, sensitive) LOOP
          PERFORM pg_temp.same(concat_ws(' ', change.what, kind, is_sensitive, helper),
            CASE WHEN pg_temp.attempt(change.statement) = 'allowed' THEN 'allowed'
              WHEN helper = 'read' THEN 'refused' ELSE pg_temp.attempt(change.statement) END,
            CASE helper WHEN '' THEN 'allowed' WHEN 'read' THEN 'refused'
              ELSE CASE WHEN is_sensitive THEN change.sensitive ELSE change.ordinary END END);
        END LOOP;
      END LOOP;
    END LOOP;

    -- What is new in a circle with joint ownership belongs to its owners from the start.
    PERFORM pg_temp.console(mom);
    PERFORM context.set_agent_access(app, access_revision, false, 'edit', '{}', '{}') FROM context.agents WHERE agent_id = app;
    PERFORM pg_temp.assistant(mom, 'app');
    ours := context.add_record(kind, 'as_joint', 'New', p_mime => CASE kind WHEN 'file' THEN 'text/plain' END,
      p_checksum => CASE kind WHEN 'file' THEN pg_temp.blob('new') END);
    INSERT INTO context.record_members (record_id, user_id, role) VALUES (ours, lee, 'owner');
    PERFORM pg_temp.same('owners of a new ' || kind, (SELECT count(*)::text FROM context.record_members WHERE record_id = ours AND role = 'owner'), '3');
  END LOOP;
END $$;

ROLLBACK;

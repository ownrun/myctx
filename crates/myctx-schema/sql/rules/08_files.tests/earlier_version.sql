-- Which earlier version somebody can go back to.
BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/files.sql
\ir ../../helpers/blob.sql
\ir ../../helpers/assistants.sql
INSERT INTO context.users (username) VALUES ('e_mom'), ('e_dad'), ('e_lee');

DO $$
DECLARE
  mom uuid := context.resolve_user_id('e_mom');
  dad uuid := context.resolve_user_id('e_dad');
  lee uuid := context.resolve_user_id('e_lee');
  file uuid;
  item record;
BEGIN
  SET LOCAL ROLE myctx_request;
  PERFORM pg_temp.console(mom);
  file := context.add_record('file', 'e_mom', 'lease', p_mime => 'text/plain', p_checksum => pg_temp.blob('one'));
  INSERT INTO context.record_members (record_id, user_id, role) VALUES (file, lee, 'read');
  PERFORM pg_temp.replace_file(file, 'text/plain', pg_temp.blob('two'));
  INSERT INTO context.record_members (record_id, user_id, role) VALUES (file, dad, 'write');
  PERFORM pg_temp.replace_file(file, 'text/plain', pg_temp.blob('three'));
  PERFORM pg_temp.replace_file(file, 'text/plain', pg_temp.blob('four'));
  RESET ROLE;
  UPDATE context.record_versions SET purge_at = now() + interval '1 day' WHERE record_id = file AND version = 3;

  FOR item IN SELECT * FROM (VALUES
      -- Version 3 is in the trash, and version 4 is the current one.
      ('the owner', mom, NULL, NULL, false, '1 2'),
      ('who came after the first version', dad, NULL, NULL, false, '2'),
      ('who may only read', lee, NULL, NULL, false, NULL),
      ('an assistant with the level Edit', mom, 'edit', NULL, false, '1 2'),
      ('one with the level Find', mom, 'find', NULL, false, NULL),
      ('one with an approval to read', mom, 'find', 'read', false, NULL),
      ('one with an approval to edit', mom, 'find', 'edit', false, '1 2'),
      ('one with the level Edit for something sensitive', mom, 'edit', NULL, true, NULL),
      ('one with an approval to read something sensitive', mom, 'edit', 'read', true, NULL),
      ('one with an approval to edit something sensitive', mom, 'edit', 'edit', true, '1 2'),
      ('the owner of something sensitive', mom, NULL, NULL, true, '1 2')
    ) c (who, person, level, approved, sensitive, versions) LOOP
    PERFORM pg_temp.console(item.person);
    -- First, because it ends the approvals.
    IF item.sensitive THEN PERFORM pg_temp.sensitive(file); END IF;
    IF item.level IS NOT NULL THEN
      PERFORM pg_temp.assistant(item.person, 'app');
      UPDATE context.agents SET level = item.level;
      DELETE FROM context.record_grants;
      INSERT INTO context.record_grants (user_id, record_id, agent_id, asked, level, granted_at)
        SELECT item.person, file, current_setting('myctx.agent_id'), item.approved, item.approved, now()
        WHERE item.approved IS NOT NULL;
    END IF;
    SET LOCAL ROLE myctx_request;
    PERFORM pg_temp.same(item.who, (SELECT string_agg(n::text, ' ' ORDER BY n)
      FROM generate_series(1, 5) n, context.earlier_version(file, n)), item.versions);
    RESET ROLE;
  END LOOP;
END $$;
ROLLBACK;

-- Only an owner in the console sees that the contents of a file are missing. The entry can name a version that others
-- cannot see.
BEGIN;
\ir ../../helpers/blob.sql
\ir ../../helpers/assistants.sql
INSERT INTO context.users (username) VALUES ('mi_mom'), ('mi_dad');

CREATE FUNCTION pg_temp.seen() RETURNS text
LANGUAGE sql AS $$
  SELECT string_agg(DISTINCT action, ' ' ORDER BY action) FROM context.audit_log WHERE table_name = 'context.records'
$$;

DO $$
DECLARE
  mom constant uuid := context.resolve_user_id('mi_mom');
  dad constant uuid := context.resolve_user_id('mi_dad');
  file uuid;
  app text;
BEGIN
  PERFORM pg_temp.console(mom);
  SET LOCAL ROLE myctx_request;
  file := context.add_record('file', 'mi_mom', 'scan.txt', p_mime => 'text/plain', p_checksum => pg_temp.blob('scan'));
  INSERT INTO context.record_members (record_id, user_id, role) VALUES (file, dad, 'write');
  RESET ROLE;
  PERFORM context.log_change(file, 'UPDATE', '{tags}');
  PERFORM context.log_change(file, 'MISSING', '{}', (SELECT id FROM context.record_versions WHERE record_id = file));

  SET LOCAL ROLE myctx_request;
  PERFORM pg_temp.same('an owner in the console', pg_temp.seen(), 'INSERT MISSING UPDATE');
  PERFORM pg_temp.console(dad);
  PERFORM pg_temp.same('somebody who may edit it', pg_temp.seen(), 'UPDATE');
  PERFORM pg_temp.assistant(mom, 'app');
  app := current_setting('myctx.agent_id');
  PERFORM pg_temp.console(mom);
  PERFORM context.set_agent_access(app, 1, true, 'edit', NULL, NULL);
  PERFORM pg_temp.assistant(mom, 'app');
  PERFORM pg_temp.same('an assistant of the owner', pg_temp.seen(), 'INSERT UPDATE');
  RESET ROLE;
END $$;
ROLLBACK;

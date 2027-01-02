-- The reason for adding a file is also in the log of its document, so only who may read both sees that entry.
BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/blob.sql
\ir ../../helpers/assistants.sql
INSERT INTO context.users (username) VALUES ('ll_mom'), ('ll_dad');

CREATE FUNCTION pg_temp.reasons(p_document uuid) RETURNS text
LANGUAGE sql AS $$
  SELECT string_agg(change_reason, ', ' ORDER BY change_reason) FROM context.audit_log
  WHERE record_id = p_document AND table_name = 'context.record_links'
$$;

DO $$
DECLARE
  mom uuid := context.resolve_user_id('ll_mom');
  dad uuid := context.resolve_user_id('ll_dad');
  doc uuid;
  plain uuid;
BEGIN
  SET LOCAL ROLE myctx_request;
  PERFORM pg_temp.console(mom);
  doc := context.add_record('document', 'll_mom', 'Car');
  PERFORM set_config('myctx.reason', 'the scan', true);
  plain := pg_temp.file(doc, 'scan.txt', 'text/plain', pg_temp.blob('scan'));
  PERFORM set_config('myctx.reason', 'the code 1234', true);
  PERFORM pg_temp.file(doc, 'code.txt', 'text/plain', pg_temp.blob('code'), true);
  PERFORM set_config('myctx.reason', '', true);
  INSERT INTO context.record_members (record_id, user_id, role) VALUES (doc, dad, 'read'), (plain, dad, 'read');

  PERFORM pg_temp.same('the owner', pg_temp.reasons(doc), 'the code 1234, the scan');
  PERFORM pg_temp.assistant(mom, 'app');
  PERFORM pg_temp.same('an assistant finds the sensitive file',
    (SELECT count(*)::text FROM context.record_links WHERE from_id = doc), '2');
  PERFORM pg_temp.same('but not why it was added', pg_temp.reasons(doc), 'the scan');
  PERFORM pg_temp.assistant(mom, 'app', 'context:read');
  PERFORM pg_temp.same('an assistant that may not read files', pg_temp.reasons(doc), NULL);
  PERFORM pg_temp.console(dad);
  PERFORM pg_temp.same('someone who got access later', pg_temp.reasons(doc), NULL);
END $$;

ROLLBACK;

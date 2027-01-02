-- When a record is removed for good, its shares and links go without a word in the log.
BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/blob.sql
INSERT INTO context.users (username) VALUES ('rm_mom'), ('rm_dad');

DO $$
DECLARE
  mom uuid := context.resolve_user_id('rm_mom');
  doc uuid;
  file uuid;
  kept uuid;
  last_entry bigint;
BEGIN
  PERFORM set_config('myctx.scopes', 'console:full', true), set_config('myctx.user_id', mom::text, true);
  SET LOCAL ROLE myctx_request;
  INSERT INTO context.circles (name) VALUES ('rm_home');
  doc := context.add_record('document', 'rm_home', 'Bank', 'The PIN is 1234.');
  file := context.add_record('file', 'rm_home', 'pin.txt', p_mime => 'text/plain', p_checksum => pg_temp.blob('1234'), p_attach_to => doc);
  kept := context.add_record('document', 'rm_mom', 'Kept');
  INSERT INTO context.record_links (from_id, to_id, relation) VALUES (doc, kept, 'related_to'), (kept, doc, 'related_to');
  INSERT INTO context.record_members (record_id, user_id, role) VALUES (doc, context.resolve_user_id('rm_dad'), 'owner');
  RESET ROLE;
  SELECT max(id) INTO last_entry FROM context.audit_log;

  -- The owner of the database, without a person.
  PERFORM set_config('myctx.user_id', '', true), set_config('myctx.scopes', '', true);
  SET LOCAL ROLE myctx_owner;
  DELETE FROM context.records WHERE id IN (doc, file);
  RESET ROLE;
  IF EXISTS (SELECT FROM context.audit_log WHERE id > last_entry) THEN RAISE EXCEPTION 'FAIL: the removal was logged'; END IF;
  IF (SELECT array_agg(id) FROM context.records) <> ARRAY[kept] OR EXISTS (SELECT FROM context.record_links)
     OR EXISTS (SELECT FROM context.record_members WHERE record_id <> kept) OR EXISTS (SELECT FROM context.record_circles) THEN
    RAISE EXCEPTION 'FAIL: something of a removed record is left';
  END IF;
END $$;
ROLLBACK;

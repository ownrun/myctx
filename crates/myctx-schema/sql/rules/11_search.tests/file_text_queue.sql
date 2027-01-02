-- Every text file without a saved text has a job, and the worker reads it only for somebody who may.
BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/blob.sql
INSERT INTO context.users (username) VALUES ('text_owner'), ('text_editor'), ('text_reader');

-- Claim the next job as the server does.
CREATE FUNCTION pg_temp.claim(p_embeddings boolean DEFAULT false, OUT ticket uuid, OUT reader uuid)
LANGUAGE plpgsql AS $$
BEGIN
  SET LOCAL ROLE myctx_runtime;
  SELECT c.ticket, c.reader INTO ticket, reader FROM mcp.claim_file_text_work(p_embeddings, 1) c;
  RESET ROLE;
END $$;
-- The files with a job that is due, then all with a job.
CREATE FUNCTION pg_temp.due() RETURNS uuid[] LANGUAGE sql AS $$
  SELECT ARRAY(SELECT record_id FROM context.file_text_work WHERE ready_at <= clock_timestamp() ORDER BY record_id)
$$;
CREATE FUNCTION pg_temp.jobs() RETURNS uuid[] LANGUAGE sql AS $$
  SELECT ARRAY(SELECT record_id FROM context.file_text_work ORDER BY record_id)
$$;

DO $$
DECLARE
  owner_id uuid := context.resolve_user_id('text_owner');
  editor_id uuid := context.resolve_user_id('text_editor');
  reader_id uuid := context.resolve_user_id('text_reader');
  note uuid;
  secret uuid;
  job record;
  old_ticket uuid;
BEGIN
  INSERT INTO context.blobs (sha256, size_bytes, uri) VALUES (repeat('e', 64), 9, 'store:main/v1/' || gen_random_uuid());
  SET LOCAL ROLE myctx_request;
  SET LOCAL myctx.scopes = 'console:full';
  PERFORM set_config('myctx.user_id', owner_id::text, true);
  INSERT INTO context.circles (name) VALUES ('text_team');
  -- Only text files get a job.
  PERFORM context.add_record('document', 'text_owner', 'A document', 'its text');
  PERFORM context.add_record('file', 'text_owner', 'photo.png', p_mime => 'image/png', p_checksum => pg_temp.blob('photo'));
  PERFORM context.add_record('file', 'text_owner', 'link.txt', p_mime => 'text/plain', p_uri => 'paperless:doc/1');
  note := context.add_record('file', 'text_owner', 'note.txt', p_mime => 'text/plain', p_checksum => pg_temp.blob('note'));
  RESET ROLE;
  ASSERT pg_temp.jobs() = ARRAY[note], 'only the text file';
  ASSERT (SELECT bool_and(context.is_text_type(mime) IS TRUE) FROM unnest(ARRAY['text/plain', 'text/yaml', 'application/json',
    'application/ld+json', 'application/xml', 'application/xhtml+xml', 'application/yaml', 'application/x-yaml']) mime), 'a text';
  ASSERT (SELECT bool_and(context.is_text_type(mime) IS FALSE) FROM unnest(ARRAY[NULL, '', 'application/octet-stream',
    'application/pdf', 'image/svg+xml', 'application/jsonl', 'application/xml-dtd', 'x-text/plain']) mime), 'no text';

  -- The claim goes to one worker, for a person who can edit the file. Only that worker learns which file it is.
  job := pg_temp.claim();
  ASSERT job.reader = owner_id AND job.ticket IS NOT NULL, 'claimed for the owner';
  ASSERT pg_temp.claim() IS NULL AND pg_temp.due() = '{}', 'nothing for a second worker';
  SET LOCAL ROLE myctx_request;
  ASSERT context.file_text_work_record(job.ticket, false) IS NULL, 'another actor';
  SET LOCAL myctx.actor = 'file-worker';
  ASSERT context.file_text_work_record(job.ticket, false) = note, 'the worker';
  ASSERT context.file_text_work_record(gen_random_uuid(), false) IS NULL, 'a wrong ticket';
  PERFORM set_config('myctx.user_id', editor_id::text, true);
  ASSERT context.file_text_work_record(job.ticket, false) IS NULL, 'another person';
  PERFORM set_config('myctx.user_id', owner_id::text, true);

  -- A worker that stopped loses its claim after some minutes, and can no longer finish the job.
  RESET ROLE;
  old_ticket := job.ticket;
  UPDATE context.file_text_work SET ready_at = clock_timestamp();
  job := pg_temp.claim();
  ASSERT job.ticket <> old_ticket, 'a new claim';
  PERFORM mcp.finish_file_text_work(old_ticket, NULL);
  PERFORM mcp.finish_file_text_work(old_ticket, 60);
  ASSERT (SELECT lease FROM context.file_text_work) = job.ticket, 'an old claim changed the job';

  -- New contents cancel the claim of the old ones.
  SET LOCAL ROLE myctx_request;
  PERFORM pg_temp.replace_file(note, 'text/plain', pg_temp.blob('new note'));
  RESET ROLE;
  PERFORM mcp.finish_file_text_work(job.ticket, NULL);
  ASSERT pg_temp.due() = ARRAY[note], 'new contents were lost';
  -- An error postpones the job, and a success ends it.
  job := pg_temp.claim();
  PERFORM mcp.finish_file_text_work(job.ticket, 60);
  ASSERT pg_temp.due() = '{}' AND pg_temp.jobs() = ARRAY[note], 'later again';
  UPDATE context.file_text_work SET ready_at = clock_timestamp();
  job := pg_temp.claim();
  SET LOCAL ROLE myctx_request;
  PERFORM pg_temp.page(note, 1, 'new note');
  RESET ROLE;
  PERFORM mcp.finish_file_text_work(job.ticket, NULL);
  ASSERT pg_temp.jobs() = '{}', 'done';

  -- The text goes along with the new version of a new name, so there is nothing to read.
  SET LOCAL ROLE myctx_request;
  PERFORM pg_temp.save(note, 'Renamed.txt');
  RESET ROLE;
  job := pg_temp.claim();
  ASSERT job.ticket IS NULL AND pg_temp.jobs() = '{}', 'read again for a new name';

  -- A sensitive file loses its text and has none to read. As an ordinary one it needs it again.
  SET LOCAL ROLE myctx_request;
  PERFORM pg_temp.sensitive(note);
  RESET ROLE;
  ASSERT pg_temp.jobs() = '{}', 'a job for a sensitive file';
  INSERT INTO context.file_text_work (record_id) VALUES (note);
  job := pg_temp.claim();
  ASSERT job.ticket IS NULL AND pg_temp.jobs() = '{}', 'read a sensitive file';
  SET LOCAL ROLE myctx_request;
  PERFORM pg_temp.sensitive(note, false);
  RESET ROLE;
  ASSERT pg_temp.due() = ARRAY[note], 'ordinary again';

  -- The same for the archive and the trash.
  UPDATE context.records SET archived_at = now() WHERE id = note;
  job := pg_temp.claim();
  ASSERT job.ticket IS NULL AND pg_temp.jobs() = '{}', 'read an archived file';
  UPDATE context.records SET archived_at = NULL WHERE id = note;
  ASSERT pg_temp.due() = ARRAY[note], 'back from the archive';
  UPDATE context.records SET deleted_at = now(), purge_at = now() WHERE id = note;
  job := pg_temp.claim();
  ASSERT job.ticket IS NULL AND pg_temp.jobs() = '{}', 'read a file in the trash';
  UPDATE context.records SET deleted_at = NULL, purge_at = NULL WHERE id = note;
  ASSERT pg_temp.due() = ARRAY[note], 'back from the trash';

  -- Nobody who can edit it has an account in use, so it waits. Access of somebody else makes it due.
  SET LOCAL ROLE myctx_request;
  INSERT INTO context.record_members (record_id, user_id, role) VALUES (note, reader_id, 'read');
  RESET ROLE;
  UPDATE context.users SET enabled = false WHERE id = owner_id;
  job := pg_temp.claim();
  ASSERT job.ticket IS NULL AND job.reader IS NULL, 'read for somebody who may only read';
  ASSERT pg_temp.due() = '{}' AND pg_temp.jobs() = ARRAY[note], 'waits';
  UPDATE context.users SET enabled = true WHERE id = owner_id;
  SET LOCAL ROLE myctx_request;
  INSERT INTO context.record_members (record_id, user_id, role) VALUES (note, editor_id, 'write');
  RESET ROLE;
  ASSERT pg_temp.due() = ARRAY[note], 'new access';
  UPDATE context.users SET enabled = false WHERE id = owner_id;
  job := pg_temp.claim();
  ASSERT job.reader = editor_id, 'for the editor';
  UPDATE context.users SET enabled = true WHERE id = owner_id;
  DELETE FROM context.file_text_work;

  -- The contents of an encrypted store are read only for semantic search, and only with files.
  SET LOCAL ROLE myctx_request;
  secret := context.add_record('file', 'text_team', 'encrypted.txt', p_mime => 'text/plain', p_checksum => repeat('e', 64));
  RESET ROLE;
  job := pg_temp.claim(true);
  ASSERT job.ticket IS NULL AND pg_temp.due() = '{}', 'nobody enrolled';
  INSERT INTO context.embedding_users (user_id, include_files) VALUES (owner_id, true);
  INSERT INTO context.embedding_circles (circle, include_files) VALUES ('text_team', true);
  ASSERT pg_temp.due() = ARRAY[secret], 'enrolled';
  job := pg_temp.claim(false);
  ASSERT job.ticket IS NULL AND pg_temp.due() = '{}', 'semantic search is off';

  -- A worker that starts adds what has no job, and what waits goes on waiting.
  SET LOCAL ROLE myctx_runtime;
  PERFORM mcp.queue_missing_file_texts(1);
  RESET ROLE;
  ASSERT pg_temp.due() = ARRAY[note] AND pg_temp.jobs() = ARRAY[note, secret], 'the start';
  DELETE FROM context.file_text_work;
  UPDATE context.records SET archived_at = now() WHERE id = note;
  PERFORM mcp.queue_missing_file_texts(1);
  ASSERT pg_temp.jobs() = ARRAY[secret], 'a job for an archived file';
  job := pg_temp.claim(true);
  ASSERT job.reader = owner_id, 'read for semantic search';
END $$;

-- The file that a ticket opens now, for the person it was given for.
CREATE FUNCTION pg_temp.opens(p_ticket uuid, p_embeddings boolean DEFAULT true) RETURNS uuid LANGUAGE plpgsql AS $$
DECLARE
  file uuid;
BEGIN
  SET LOCAL ROLE myctx_request;
  file := context.file_text_work_record(p_ticket, p_embeddings);
  RESET ROLE;
  RETURN file;
END $$;

DO $$
DECLARE
  owner_id uuid := context.resolve_user_id('text_owner');
  file uuid;
  job record;
  change text;
BEGIN
  DELETE FROM context.file_text_work;
  PERFORM set_config('myctx.user_id', owner_id::text, true);
  -- A ticket opens nothing after a change that takes the text away from the worker.
  file := context.add_record('file', 'text_owner', 'a.txt', p_mime => 'text/plain', p_checksum => pg_temp.blob('a'));
  job := pg_temp.claim();
  ASSERT pg_temp.opens(job.ticket, false) = file, 'an open claim';
  PERFORM pg_temp.sensitive(file);
  ASSERT pg_temp.opens(job.ticket, false) IS NULL, 'sensitive after the claim';
  DELETE FROM context.file_text_work;
  file := context.add_record('file', 'text_owner', 'b.txt', p_mime => 'text/plain', p_checksum => pg_temp.blob('b'));
  job := pg_temp.claim();
  PERFORM pg_temp.replace_file(file, 'application/pdf', pg_temp.blob('%PDF'));
  ASSERT pg_temp.opens(job.ticket, false) IS NULL, 'a PDF after the claim';
  DELETE FROM context.file_text_work;
  file := context.add_record('file', 'text_owner', 'c.txt', p_mime => 'text/plain', p_checksum => repeat('e', 64));
  job := pg_temp.claim(true);
  ASSERT pg_temp.opens(job.ticket) = file AND pg_temp.opens(job.ticket, false) IS NULL, 'only for semantic search';
  UPDATE context.embedding_users SET include_files = false;
  ASSERT pg_temp.opens(job.ticket) IS NULL, 'no longer enrolled with files';
  UPDATE context.embedding_users SET include_files = true;
  ASSERT pg_temp.opens(job.ticket) = file, 'enrolled again';
  UPDATE context.records SET tags = '{no-embed}' WHERE id = file;
  ASSERT pg_temp.opens(job.ticket) IS NULL, 'no-embed after the claim';

  -- Each of these can mean that somebody may have it read now.
  FOREACH change IN ARRAY ARRAY[
    'UPDATE context.records SET tags = ''{}'' WHERE id = $1',
    'INSERT INTO context.record_circles (record_id, circle, access) VALUES ($1, ''text_team'', ''write'')',
    'UPDATE context.records SET space = ''text_team'' WHERE id = $1',
    'UPDATE context.users SET enabled = true WHERE username = ''text_owner'''
  ] LOOP
    UPDATE context.users SET enabled = false WHERE change LIKE '%enabled%' AND id = owner_id;
    UPDATE context.file_text_work SET ready_at = 'infinity', lease = NULL, reader = NULL;
    EXECUTE change USING file;
    ASSERT pg_temp.due() = ARRAY[file], change;
  END LOOP;

  -- A look without work does not go through the jobs that wait.
  DELETE FROM context.file_text_work;
  SET LOCAL session_replication_role = replica;
  INSERT INTO context.file_text_work (record_id, ready_at) SELECT gen_random_uuid(), 'infinity' FROM generate_series(1, 5000);
  SET LOCAL session_replication_role = origin;
END $$;
ANALYZE context.file_text_work;
DO $$
DECLARE
  before bigint;
  after bigint;
BEGIN
  SELECT seq_tup_read + idx_tup_fetch INTO before FROM pg_stat_xact_user_tables WHERE relname = 'file_text_work';
  ASSERT pg_temp.claim() IS NULL, 'nothing is due';
  SELECT seq_tup_read + idx_tup_fetch INTO after FROM pg_stat_xact_user_tables WHERE relname = 'file_text_work';
  ASSERT after - before < 10, format('read %s jobs', after - before);
END $$;
ROLLBACK;

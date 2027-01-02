-- An upload in parts remembers the version that has its contents, also if the file had them before.
BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/blob.sql
\ir ../../helpers/assistants.sql
INSERT INTO context.users (username) VALUES ('p_mom'), ('p_dad');
CREATE FUNCTION pg_temp.upload(p_file uuid, p_replace uuid, p_sha256 text) RETURNS void
LANGUAGE sql AS $$
  INSERT INTO mcp.blob_uploads (file_id, user_id, actor, space, replace_file_id, store_name, store_id, blob_id, s3_key, s3_upload_id,
    chunks_per_part, gen_id, gen_commitment, encrypted_dek, filename, reason, resolved_mime_type, computed_sha256, next_part_number,
    total_size_bytes, part_size_bytes, total_parts, status, expires_at)
  VALUES (p_file, context.resolve_user_id('p_mom'), 'console', 'p_mom', p_replace, 'store', gen_random_uuid(), p_file, 'k', 'u',
    5, 1, repeat('a', 64), decode(repeat('00', 72), 'hex'), 'a.pdf', 'test', 'application/pdf', p_sha256, 2,
    3, 5242880, 1, 'object_committed', now() + interval '1 day')
$$;

DO $$
DECLARE
  mom uuid := context.resolve_user_id('p_mom');
  dad uuid := context.resolve_user_id('p_dad');
  same uuid := gen_random_uuid();
  failed uuid := gen_random_uuid();
  file uuid; version uuid; other uuid; twin uuid; later uuid;
BEGIN
  PERFORM set_config('myctx.user_id', mom::text, true), set_config('myctx.scopes', 'console:full', true);
  SET LOCAL ROLE myctx_request;
  file := context.add_record('file', 'p_mom', 'a.pdf', p_mime => 'application/pdf', p_checksum => pg_temp.blob('one'));
  version := pg_temp.current_version(file);
  other := pg_temp.current_version(context.add_record('file', 'p_mom', 'b.pdf', p_mime => 'application/pdf', p_checksum => pg_temp.blob('two')));
  twin := pg_temp.current_version(context.add_record('file', 'p_mom', 'c.pdf', p_mime => 'application/pdf', p_checksum => pg_temp.blob('one')));
  RESET ROLE;
  PERFORM pg_temp.upload(same, version, encode(sha256('one'), 'hex')), pg_temp.upload(failed, version, encode(sha256('one'), 'hex'));

  -- The contents that an upload has stored belong to no version of it if publishing failed.
  SET LOCAL ROLE myctx_request;
  PERFORM context.add_blob(encode(sha256('one'), 'hex'), 3, 'store:store/v1/' || failed);
  SET LOCAL ROLE myctx_runtime;
  ASSERT NOT mcp.check_file_published(failed), 'an upload that failed after it stored the contents';

  SET LOCAL ROLE myctx_request;
  -- Neither another person, nor other contents, nor another file with the same contents count.
  PERFORM set_config('myctx.user_id', dad::text, true);
  ASSERT NOT context.note_upload_published(same, version), 'another person';
  PERFORM set_config('myctx.user_id', mom::text, true);
  ASSERT NOT context.note_upload_published(same, other), 'other contents';
  ASSERT NOT context.note_upload_published(same, twin), 'another file';
  SET LOCAL ROLE myctx_runtime;
  ASSERT NOT mcp.check_file_published(same), 'not published yet';

  -- Another upload of the same contents has changed their address already.
  SET LOCAL ROLE myctx_request;
  ASSERT context.assert_upload_publishable(same, 'store:store/v1/' || same), 'the first request';
  ASSERT context.note_upload_published(same, version), 'the first answer';
  -- A second request to finish the upload comes after somebody renamed the file.
  PERFORM context.save_record(file, 1, NULL, NULL, p_title => 'd.pdf');
  later := pg_temp.current_version(file);
  ASSERT later <> version AND NOT context.assert_upload_publishable(same, 'store:store/v1/' || same), 'the second request';
  ASSERT context.note_upload_published(same, later), 'the second answer';
  PERFORM set_config('myctx.user_id', dad::text, true);
  ASSERT NOT context.note_upload_published(same, version), 'another person does not learn that it is published';
  PERFORM set_config('myctx.user_id', mom::text, true);
  SET LOCAL ROLE myctx_runtime;
  ASSERT mcp.check_file_published(same) AND (SELECT published_version_id FROM mcp.blob_uploads WHERE file_id = same) = version, 'published';

  -- The emptied trash ended the upload after the server had asked whether it may publish.
  RESET ROLE;
  UPDATE mcp.blob_uploads SET status = 'abort_requested' WHERE file_id = failed;
  SET LOCAL ROLE myctx_request;
  ASSERT NOT context.note_upload_published(failed, later), 'ended, with the same contents';
  PERFORM context.replace_file(file, 2, 'application/pdf', pg_temp.blob('three'), p_version => failed);
  ASSERT NOT context.note_upload_published(failed, failed), 'ended, with new contents';
  RESET ROLE;
END $$;

-- An assistant cannot attach an ordinary file to a sensitive document. The person can.
DO $$
DECLARE
  mom uuid := context.resolve_user_id('p_mom');
  doc uuid; refused boolean := false;
BEGIN
  PERFORM pg_temp.console(mom);
  SET LOCAL ROLE myctx_request;
  doc := context.add_record('document', 'p_mom', 'Passport', p_sensitive => true, p_sealed => pg_temp.seal('text'));
  PERFORM pg_temp.file(doc, 'person.pdf', 'application/pdf', pg_temp.blob('one'));
  RESET ROLE;
  PERFORM pg_temp.assistant(mom, 'app');
  INSERT INTO context.record_grants (user_id, agent_id, record_id, asked, level, granted_at)
    VALUES (mom, current_setting('myctx.agent_id'), doc, 'edit', 'edit', now());
  SET LOCAL ROLE myctx_request;
  PERFORM pg_temp.file(doc, 'sensitive.pdf', 'application/pdf', pg_temp.blob('one'), true);
  BEGIN
    PERFORM pg_temp.file(doc, 'ordinary.pdf', 'application/pdf', pg_temp.blob('one'));
  EXCEPTION WHEN check_violation THEN refused := true;
  END;
  RESET ROLE;
  ASSERT refused, 'an ordinary file on a sensitive document';
END $$;
ROLLBACK;

-- A purge leaves nothing of a deleted record, and touches nothing else. Each text has a word of its own, and
-- the test looks for these words in all columns of all tables.
BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/blob.sql
INSERT INTO context.users (username) VALUES ('p_mom'), ('p_dad');

-- The words must be somewhere before the purge, or the test shows nothing.
CREATE TEMP TABLE words (word text PRIMARY KEY, place text) ON COMMIT DROP;
CREATE FUNCTION pg_temp.w(p_word text, p_place text) RETURNS text LANGUAGE sql SECURITY DEFINER AS $$
  INSERT INTO words VALUES (p_word, p_place); SELECT p_word
$$;
CREATE FUNCTION pg_temp.places(p_word text) RETURNS text[] LANGUAGE plpgsql AS $$
DECLARE c record; found boolean; result text[] := '{}';
BEGIN
  FOR c IN SELECT a.attrelid::regclass AS tbl, a.attname AS col FROM pg_attribute a JOIN pg_class r ON r.oid = a.attrelid
    WHERE r.relkind = 'r' AND r.relnamespace::regnamespace::text IN ('context', 'mcp', 'ingest') AND a.attnum > 0 AND NOT a.attisdropped LOOP
    EXECUTE format('SELECT EXISTS (SELECT FROM %s WHERE %I::text ILIKE %L)', c.tbl, c.col, '%' || p_word || '%') INTO found;
    IF found THEN result := result || format('%s.%s', c.tbl, c.col); END IF;
  END LOOP;
  RETURN result;
END $$;
CREATE FUNCTION pg_temp.upload(p_status text, p_file uuid, p_document uuid, p_replace uuid, p_word text) RETURNS void
LANGUAGE sql AS $$
  INSERT INTO mcp.blob_uploads (file_id, user_id, actor, space, document_id, replace_file_id, store_name, store_id, blob_id,
    s3_key, s3_upload_id, chunks_per_part, gen_id, gen_commitment, encrypted_dek, filename, description, reason,
    resolved_mime_type, computed_sha256, next_part_number, total_size_bytes, part_size_bytes, total_parts, status, expires_at)
  VALUES (p_file, context.resolve_user_id('p_mom'), 'console', 'p_mom', p_document, p_replace, 'store', gen_random_uuid(), gen_random_uuid(),
    'k', 'u', 5, 1, repeat('a', 64), CASE WHEN p_status NOT IN ('published', 'aborted') THEN decode(repeat('00', 72), 'hex') END,
    p_word || '.pdf', p_word, p_word, 'application/pdf', repeat('a', 64), 2, 9, 5242880, 1, p_status, now() + interval '1 day')
$$;

DO $$
DECLARE
  mom uuid := context.resolve_user_id('p_mom');
  dad uuid := context.resolve_user_id('p_dad');
  aid text := repeat('a', 64);
  doc uuid; file uuid; stays uuid; kept uuid; waiting uuid; first uuid; version uuid; item record; got text; problems text := '';
  before jsonb;
BEGIN
  INSERT INTO context.agents (user_id, agent_id, default_name) VALUES (mom, aid, 'Helper');
  PERFORM set_config('myctx.user_id', mom::text, true), set_config('myctx.scopes', 'console:full', true);
  SET LOCAL ROLE myctx_request;
  INSERT INTO context.circles (name) VALUES ('p_home');
  -- These stay: a document, a file that is attached to the deleted document, and a record that is not due yet.
  stays := context.add_record('document', 'p_mom', 'zqstays', 'zqfirst');
  first := pg_temp.current_version(stays);
  PERFORM pg_temp.save(stays, p_body => 'zqsecond');
  waiting := context.add_record('document', 'p_mom', 'zqwaiting');
  RESET ROLE;
  SELECT jsonb_object_agg(resource, used) INTO before FROM context.quota_usage WHERE user_id = mom;
  SET LOCAL ROLE myctx_request;

  PERFORM set_config('myctx.reason', pg_temp.w('zqreason', 'reason of a save'), true);
  doc := context.add_record('document', 'p_home', pg_temp.w('zqoldtitle', 'earlier title'), pg_temp.w('zqoldbody', 'earlier text'),
    ARRAY[pg_temp.w('zqoldtag', 'earlier tag')], pg_temp.w('zqprefix', 'prefix'), p_aliases => ARRAY[pg_temp.w('zqalias', 'other words')]);
  PERFORM pg_temp.save(doc, 'zqtitle', repeat('many words ', 700) || pg_temp.w('zqbody', 'text'), ARRAY[pg_temp.w('zqtag', 'tag')],
    p_aliases => ARRAY['zqalias']);
  PERFORM context.set_record_key(doc, pg_temp.w('zqkey', 'key of a person'));
  file := context.add_record('file', 'p_home', 'zqname.pdf', pg_temp.w('zqdescription', 'description'), p_mime => 'application/pdf',
    p_checksum => pg_temp.blob('one'), p_attach_to => doc);
  version := pg_temp.current_version(file);
  PERFORM pg_temp.page(file, 1, pg_temp.w('zqoldpage', 'page of an earlier version'));
  PERFORM pg_temp.replace_file(file, 'application/pdf', pg_temp.blob('two'));
  PERFORM pg_temp.page(file, 1, pg_temp.w('zqpage', 'page') || repeat(' many words', 800));
  PERFORM set_config('myctx.reason', '', true);
  kept := context.add_record('file', 'p_mom', 'zqkept.pdf', p_mime => 'application/pdf', p_checksum => pg_temp.blob('two'), p_attach_to => doc);
  PERFORM set_config('myctx.reason', pg_temp.w('zqsharing', 'reason of sharing and linking'), true);
  INSERT INTO context.record_members (record_id, user_id, role) VALUES (doc, dad, 'read');
  INSERT INTO context.record_links (from_id, to_id, relation, note) VALUES
    (doc, stays, 'needs', pg_temp.w('zqnotefrom', 'note of a link from it')), (stays, doc, 'needs', pg_temp.w('zqnoteto', 'note of a link to it'));
  PERFORM set_config('myctx.reason', '', true);
  RESET ROLE;
  UPDATE context.records SET external_key = 'paperless:0123456789abcdef0123456789abcdef:' || pg_temp.w('777000777', 'import key') WHERE id = doc;
  INSERT INTO context.audit_log (table_name, action, record_id, space, new_data) VALUES ('context.document_links', 'INSERT', stays, 'p_mom',
    jsonb_build_object('to_id', file, 'relation', 'needs', 'note', pg_temp.w('zqnoteold', 'note in an old entry')));
  INSERT INTO context.record_grants (user_id, agent_id, record_id, asked, why) VALUES (mom, aid, file, 'read', pg_temp.w('zqwhy', 'question'));
  INSERT INTO context.record_chunks (version_id, record_id, model, extractor, page_no, chunk_no, start_char, end_char, embedding)
    VALUES (pg_temp.current_version(doc), doc, 'compatible/v1/2/m', 0, 0, 0, 0, 4, ARRAY[1, 0]::real[]);
  INSERT INTO mcp.auth_audit_log (user_id, action, actor, details)
    VALUES (mom, 'secret.read', 'agent', jsonb_build_object('document_id', doc, 'key', pg_temp.w('zqfield', 'name of an old field')));
  PERFORM pg_temp.upload('published', version, NULL, NULL, pg_temp.w('zqupdone', 'finished upload'));
  -- This one found that the file had its contents already, so there is no version with its own ID.
  PERFORM pg_temp.upload('published', gen_random_uuid(), NULL, NULL, pg_temp.w('zqupsame', 'finished upload of the same contents'));
  UPDATE mcp.blob_uploads SET published_version_id = version WHERE filename = 'zqupsame.pdf';
  PERFORM pg_temp.upload('aborted', gen_random_uuid(), doc, NULL, pg_temp.w('zqupended', 'ended upload'));
  PERFORM pg_temp.upload('object_committed', gen_random_uuid(), doc, NULL, pg_temp.w('zqupopen', 'open upload to the document'));
  PERFORM pg_temp.upload('open', gen_random_uuid(), NULL, version, pg_temp.w('zqupreplace', 'open upload that replaces the file'));
  -- The file was added, but the server has not marked the upload yet.
  PERFORM pg_temp.upload('object_committed', pg_temp.current_version(kept), doc, NULL, 'zqkeptupload');

  FOR item IN SELECT * FROM words LOOP
    IF pg_temp.places(item.word) = '{}' THEN problems := problems || format(E'\n%s (%s) was nowhere before', item.word, item.place); END IF;
  END LOOP;

  SET LOCAL ROLE myctx_request;
  PERFORM context.move_to_trash(waiting, 1, 30);
  PERFORM context.move_to_trash(stays, 2, 0, first);
  PERFORM context.move_to_trash(id, revision, 0) FROM context.records WHERE id IN (doc, file);
  RESET ROLE;
  -- A link that someone made while the record went to the trash.
  INSERT INTO mcp.file_links (digest, owner_id, kind, target_id, payload, issued_at, expires_at)
    VALUES (sha256('x'), mom, 'download', version, to_jsonb(pg_temp.w('zqlink', 'link')), now(), now() + interval '1 hour');

  -- Only the owner of the database.
  FOREACH got IN ARRAY ARRAY['myctx_request', 'myctx_runtime'] LOOP
    ASSERT NOT has_function_privilege(got, 'context.purge_trash(integer)', 'EXECUTE')
      AND NOT has_function_privilege(got, 'context.rebuild_vocabulary()', 'EXECUTE')
      AND NOT has_table_privilege(got, 'context.records', 'DELETE') AND NOT has_table_privilege(got, 'context.record_versions', 'DELETE'), got;
  END LOOP;
  PERFORM set_config('myctx.user_id', '', true), set_config('myctx.scopes', '', true);
  SET LOCAL ROLE myctx_owner;
  -- No more than asked for.
  SELECT string_agg(p::text, ' ' ORDER BY n) INTO got FROM generate_series(1, 4) n, LATERAL (SELECT * FROM context.purge_trash(1 + n * 0)) p;
  ASSERT got = '(0,1) (1,0) (1,0) (0,0)', 'each run removed ' || got;
  ASSERT (SELECT (records, versions) = (0, 0) FROM context.purge_trash()), 'nothing is left to do';
  PERFORM context.rebuild_vocabulary();
  RESET ROLE;

  FOR item IN SELECT * FROM words LOOP
    IF pg_temp.places(item.word) <> '{}' THEN problems := problems || format(E'\n%s (%s) is in %s', item.word, item.place, pg_temp.places(item.word)); END IF;
  END LOOP;
  -- The titles are only in the entry that tells the owners.
  FOREACH got IN ARRAY ARRAY['zqtitle', 'zqname'] LOOP
    IF pg_temp.places(got) <> '{context.audit_log.old_data}' THEN problems := problems || format(E'\n%s is in %s', got, pg_temp.places(got)); END IF;
  END LOOP;
  -- No table but the logs has the ID.
  FOREACH got IN ARRAY ARRAY[doc, file, version, first]::text[] LOOP
    IF EXISTS (SELECT FROM unnest(pg_temp.places(got)) p WHERE p NOT IN (
        'context.audit_log.record_id', 'context.audit_log.version_id', 'mcp.auth_audit_log.details', 'mcp.blob_uploads.document_id',
        'mcp.blob_uploads.replace_file_id')) THEN
      problems := problems || format(E'\nthe ID %s is in %s', got, pg_temp.places(got));
    END IF;
  END LOOP;
  IF problems <> '' THEN RAISE EXCEPTION 'FAIL:%', problems; END IF;

  -- Everything else is as it was.
  ASSERT pg_temp.places('zqfirst') = '{}' AND pg_temp.places('zqsecond') @> '{context.search_vocab.word,context.record_texts.body}', 'the document with an earlier version';
  ASSERT (SELECT deleted_at IS NOT NULL FROM context.records WHERE id = waiting), 'not due yet';
  ASSERT (SELECT count(*) FROM context.records) = 3 AND EXISTS (SELECT FROM context.records WHERE id = kept), 'the attached file';
  ASSERT (SELECT jsonb_object_agg(filename, status) FROM mcp.blob_uploads WHERE filename <> 'deleted') = '{"zqkeptupload.pdf":"object_committed"}', 'the upload of the attached file';
  ASSERT (SELECT array_agg(status) FROM mcp.blob_uploads WHERE filename = 'deleted') = '{abort_requested,abort_requested}', 'open uploads end';
  ASSERT (SELECT jsonb_object_agg(resource, used) FROM context.quota_usage WHERE user_id = mom) = before || jsonb_build_object(
    'documents', (before ->> 'documents')::integer + 1, 'content_bytes', (before ->> 'content_bytes')::integer + 10, 'file_bytes', 3), 'quota';

  -- The log tells the last owners what is gone, and nobody else.
  PERFORM set_config('myctx.user_id', mom::text, true), set_config('myctx.scopes', 'console:full', true);
  SET LOCAL ROLE myctx_request;
  ASSERT (SELECT array_agg((old_data ->> 'title', action, context.person_name(changed_by), changed_at < clock_timestamp())::text ORDER BY old_data ->> 'title') FROM context.audit_log WHERE record_id IN (doc, file))
    = '{"(zqname.pdf,DELETE,p_mom,t)","(zqtitle,DELETE,p_mom,t)"}', 'what the owner sees';
  PERFORM set_config('myctx.agent_id', aid, true);
  ASSERT NOT EXISTS (SELECT FROM context.audit_log WHERE record_id IN (doc, file)), 'what an assistant sees';
  PERFORM set_config('myctx.agent_id', '', true), set_config('myctx.user_id', dad::text, true);
  ASSERT NOT EXISTS (SELECT FROM context.audit_log WHERE record_id IN (doc, file)), 'what a reader sees';
END $$;
ROLLBACK;

-- What was read from the contents of a file stays while a version has these contents, and they count until then.
BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/blob.sql
INSERT INTO context.users (username) VALUES ('p_mom');
DO $$
DECLARE
  mom uuid := context.resolve_user_id('p_mom');
  file uuid; first uuid; second uuid;
  used bigint[];
BEGIN
  PERFORM set_config('myctx.user_id', mom::text, true), set_config('myctx.scopes', 'console:full', true);
  SET LOCAL ROLE myctx_request;
  file := context.add_record('file', 'p_mom', 'scan.pdf', p_mime => 'application/pdf', p_checksum => pg_temp.blob('one'));
  first := pg_temp.current_version(file);
  PERFORM pg_temp.page(file, 1, 'read from one');
  PERFORM pg_temp.save(file, p_title => 'letter.pdf');
  second := pg_temp.current_version(file);
  PERFORM pg_temp.replace_file(file, 'application/pdf', pg_temp.blob('three'));
  PERFORM context.move_to_trash(file, 3, 0, second);
  RESET ROLE;
  PERFORM context.purge_trash();
  ASSERT (SELECT array_agg((version_id = first, body)::text) FROM context.record_pages) = '{"(t,\"read from one\")"}', 'the text moved back';
  used := ARRAY(SELECT q.used FROM context.quota_usage q WHERE user_id = mom AND resource = 'file_bytes');
  SET LOCAL ROLE myctx_request;
  PERFORM context.move_to_trash(file, r.revision, 0, first) FROM context.records r WHERE r.id = file;
  RESET ROLE;
  PERFORM context.purge_trash();
  ASSERT used = '{8}' AND (SELECT q.used FROM context.quota_usage q WHERE user_id = mom AND resource = 'file_bytes') = 5, 'the quota';
  ASSERT NOT EXISTS (SELECT FROM context.record_pages), 'the text went with the last version';
END $$;
ROLLBACK;

-- Domain text CHECK constraint parity with crates/myctx-types.
BEGIN;
\ir ../../helpers/records.sql

INSERT INTO context.users (username)
VALUES ('t_dom_alice'), (repeat('s', 63));

DO $$
DECLARE
  v_alice_uid  uuid := context.resolve_user_id('t_dom_alice');
  v_max_space  text := repeat('s', 63);
  v_max_uid    uuid := context.resolve_user_id(v_max_space);
  v_connected_account_id  uuid;
  v_src_hex    text;
  v_doc_id     uuid;
  v_file_id    uuid;
  v_upload_id  uuid;
  v_50_tags    text[];
  v_51_tags    text[];
  v_bad        text;
  v_state      text;
  v_hash       text := repeat('a', 64);
  v_dek        bytea := decode(repeat('00', 72), 'hex');
BEGIN
  -- 1. Helper privileges: granted to myctx_request (and inherited by myctx_request), denied to PUBLIC & myctx_runtime.
  ASSERT NOT pg_catalog.has_function_privilege('public', 'context.valid_tags(text[])', 'EXECUTE'),
    'PUBLIC must not execute context.valid_tags';
  ASSERT NOT pg_catalog.has_function_privilege('myctx_runtime', 'context.valid_tags(text[])', 'EXECUTE'),
    'myctx_runtime must not execute context.valid_tags';
  ASSERT pg_catalog.has_function_privilege('myctx_request', 'context.valid_tags(text[])', 'EXECUTE'),
    'myctx_request must execute context.valid_tags';
  ASSERT pg_catalog.has_function_privilege('myctx_request', 'context.valid_tags(text[])', 'EXECUTE'),
    'myctx_request must execute context.valid_tags';

  SELECT array_agg('tag-' || lpad(g::text, 2, '0') ORDER BY g) INTO v_50_tags FROM generate_series(1, 50) g;
  SELECT array_agg('tag-' || lpad(g::text, 2, '0') ORDER BY g) INTO v_51_tags FROM generate_series(1, 51) g;

  -- 2. Direct context.valid_tags() checks: valid edge cases and invalid rejections.
  ASSERT context.valid_tags('{}'::text[]), 'empty tags array must pass';
  ASSERT context.valid_tags(v_50_tags), '50 tags must pass';
  ASSERT context.valid_tags(ARRAY[repeat('a', 64)]), '64-char tag must pass';
  ASSERT context.valid_tags(ARRAY['café', 'übung', 'привет', '東京', 'ελλάδα']),
    'Unicode lowercase tags must pass';

  ASSERT NOT context.valid_tags(NULL), 'NULL tags array must fail';
  ASSERT NOT context.valid_tags(v_51_tags), '51 tags must fail';
  ASSERT NOT context.valid_tags(ARRAY[repeat('a', 65)]), '65-char tag must fail';
  ASSERT NOT context.valid_tags(ARRAY['']), 'empty tag element must fail';
  ASSERT NOT context.valid_tags(ARRAY[' lead']), 'leading space tag must fail';
  ASSERT NOT context.valid_tags(ARRAY['trail ']), 'trailing space tag must fail';
  ASSERT NOT context.valid_tags(ARRAY['Upper']), 'uppercase ASCII tag must fail';
  ASSERT NOT context.valid_tags(ARRAY['Café']), 'uppercase Latin-1 tag must fail';
  ASSERT NOT context.valid_tags(ARRAY['Übung']), 'uppercase umlaut tag must fail';
  ASSERT NOT context.valid_tags(ARRAY['Привет']), 'uppercase Cyrillic tag must fail';
  ASSERT NOT context.valid_tags(ARRAY[E'a\nb']), 'LF in tag must fail';
  ASSERT NOT context.valid_tags(ARRAY[E'a\rb']), 'CR in tag must fail';
  ASSERT NOT context.valid_tags(ARRAY[E'a\tb']), 'TAB in tag must fail';
  ASSERT NOT context.valid_tags(ARRAY['a' || chr(1) || 'b']), 'SOH control char in tag must fail';
  ASSERT NOT context.valid_tags(ARRAY['a' || chr(127) || 'b']), 'DEL control char in tag must fail';
  ASSERT NOT context.valid_tags(ARRAY['a' || chr(133) || 'b']), 'C1 NEL control char in tag must fail';
  ASSERT NOT context.valid_tags(ARRAY['ok', NULL]), 'NULL tag element must fail';
  ASSERT NOT context.valid_tags(ARRAY[['a'], ['b']]), '2-D tags array must fail';

  -- 3. Valid boundary writes under runtime capability role myctx_request.
  SET LOCAL ROLE myctx_request;
  PERFORM pg_catalog.set_config('myctx.scopes', 'console:full', true);
  PERFORM pg_catalog.set_config('myctx.user_id', v_max_uid::text, true);

  v_doc_id := context.add_record('document', v_max_space, repeat('t', 300), p_tags => v_50_tags);

  PERFORM pg_catalog.set_config('myctx.user_id', v_alice_uid::text, true);

  INSERT INTO ingest.connected_accounts (owner_user_id, name, kind, config, login)
  VALUES (v_alice_uid, 'Constraint Mail', 'imap', '{}'::jsonb, decode('02' || repeat('00', 48), 'hex'))
  RETURNING id INTO v_connected_account_id;
  v_src_hex := replace(v_connected_account_id::text, '-', '');

  -- Max-length import external_key (6 + 32 + 1 + 161 = 200 chars), Unicode title and tags.
  v_doc_id := context.add_record('document', 't_dom_alice', 'Café Übung 東京', p_tags => ARRAY['café', 'übung', 'привет', '東京', repeat('z', 64)], p_key => 'email:' || v_src_hex || ':' || repeat('k', 161));

  -- Empty tags array + NULL external_key.
  v_doc_id := context.add_record('document', 't_dom_alice', 'Plain note', p_tags => '{}'::text[], p_key => NULL);

  -- Valid record_keys boundary (200 chars and Unicode).
  ASSERT context.set_record_key(v_doc_id, repeat('u', 200)), '200-char user key must pass';
  ASSERT context.set_record_key(v_doc_id, 'café-東京-key'), 'Unicode user key must pass';

  -- Valid context.record_versions boundary (1024 chars and Unicode).
  v_file_id := pg_temp.file(v_doc_id, repeat('f', 1020) || '.pdf', 'application/pdf', NULL, p_uri => 'paperless:doc/1');
  PERFORM pg_temp.file(v_doc_id, 'résumé-東京.pdf', 'application/pdf', NULL, p_uri => 'paperless:doc/1');

  -- Valid ingest.sync_places boundary (200 chars and Unicode).
  INSERT INTO ingest.sync_places (connected_account_id, part, place)
  VALUES (v_connected_account_id, repeat('m', 200), '{}'),
         (v_connected_account_id, 'Rechnungen/Büro/東京', '{}');

  -- 4. Runtime CHECK rejections on context.records.
  -- Title > 300 chars and control characters rejected.
  FOREACH v_bad IN ARRAY ARRAY[
    repeat('t', 301),
    '',
    '   ',
    E'line1\nline2',
    E'line1\rline2',
    E'col1\tcol2',
    'a' || chr(1) || 'b',
    'a' || chr(127) || 'b',
    'a' || chr(133) || 'b'
  ] LOOP
    v_state := NULL;
    BEGIN
      PERFORM context.add_record('document', 't_dom_alice', v_bad);
    EXCEPTION WHEN check_violation THEN v_state := SQLSTATE; END;
    ASSERT v_state = '23514', format('bad title %L must fail check_violation', v_bad);
  END LOOP;

  -- Import external_key > 200 chars or with control characters rejected.
  FOREACH v_bad IN ARRAY ARRAY[
    'email:' || v_src_hex || ':' || repeat('k', 162),
    'email:' || v_src_hex || ':' || E'a\nb',
    'email:' || v_src_hex || ':' || E'a\rb',
    'email:' || v_src_hex || ':' || E'a\tb',
    'email:' || v_src_hex || ':' || chr(1),
    'email:' || v_src_hex || ':' || chr(127),
    'user-chosen-key'
  ] LOOP
    v_state := NULL;
    BEGIN
      PERFORM context.add_record('document', 't_dom_alice', 'Bad key', p_key => v_bad);
    EXCEPTION WHEN check_violation THEN v_state := SQLSTATE; END;
    ASSERT v_state = '23514', format('bad external_key %L must fail check_violation', v_bad);
  END LOOP;

  -- Tags > 50, > 64 chars, or containing control chars rejected.
  v_state := NULL;
  BEGIN
    PERFORM context.add_record('document', 't_dom_alice', 'Too many tags', p_tags => v_51_tags);
  EXCEPTION WHEN check_violation THEN v_state := SQLSTATE; END;
  ASSERT v_state = '23514', '51 tags must fail check_violation';

  FOREACH v_bad IN ARRAY ARRAY[
    repeat('x', 65),
    E'a\nb',
    E'a\rb',
    E'a\tb',
    'a' || chr(1),
    'a' || chr(127)
  ] LOOP
    v_state := NULL;
    BEGIN
      PERFORM context.add_record('document', 't_dom_alice', 'Bad tag', p_tags => ARRAY[v_bad]);
    EXCEPTION WHEN check_violation THEN v_state := SQLSTATE; END;
    ASSERT v_state = '23514', format('bad tag %L must fail check_violation', v_bad);
  END LOOP;

  -- 5. Runtime CHECK rejections on context.record_keys.key.
  FOREACH v_bad IN ARRAY ARRAY[
    '',
    ' ',
    ' leading',
    'trailing ',
    repeat('u', 201),
    E'key\nnewline',
    E'key\rcr',
    E'key\ttab',
    'key' || chr(1),
    'key' || chr(127),
    'email:' || v_src_hex || ':reserved'
  ] LOOP
    v_state := NULL;
    BEGIN
      PERFORM context.set_record_key(v_doc_id, v_bad);
    EXCEPTION WHEN check_violation THEN v_state := SQLSTATE; END;
    ASSERT v_state = '23514', format('bad record_keys.key %L must fail check_violation', v_bad);
  END LOOP;

  -- 6. Runtime CHECK rejections on context.record_versions.filename.
  FOREACH v_bad IN ARRAY ARRAY[
    '',
    '   ',
    repeat('f', 1025),
    E'bad\nname.pdf',
    E'bad\rname.pdf',
    E'bad\tname.pdf',
    'bad' || chr(1) || '.pdf',
    'bad' || chr(127) || '.pdf'
  ] LOOP
    v_state := NULL;
    BEGIN
      PERFORM pg_temp.file(v_doc_id, v_bad, 'application/pdf', NULL, p_uri => 'paperless:doc/1');
    EXCEPTION WHEN check_violation THEN v_state := SQLSTATE; END;
    ASSERT v_state = '23514', format('bad context.record_versions.filename %L must fail check_violation', v_bad);
  END LOOP;

  -- 7. Runtime CHECK rejections on ingest.sync_places.part.
  FOREACH v_bad IN ARRAY ARRAY[
    '',
    '   ',
    ' INBOX',
    'INBOX ',
    repeat('m', 201),
    E'Work\nArchive',
    E'Work\rArchive',
    E'Work\tArchive',
    'Work' || chr(1),
    'Work' || chr(127)
  ] LOOP
    v_state := NULL;
    BEGIN
      INSERT INTO ingest.sync_places (connected_account_id, part, place)
      VALUES (v_connected_account_id, v_bad, '{}');
    EXCEPTION WHEN check_violation THEN v_state := SQLSTATE; END;
    ASSERT v_state = '23514', format('bad sync_places.part %L must fail check_violation', v_bad);
  END LOOP;

  -- 8. mcp.blob_uploads.filename valid edge cases and CHECK rejections as myctx_runtime.
  RESET ROLE;
  PERFORM pg_catalog.set_config('myctx.user_id', '', true);
  PERFORM pg_catalog.set_config('myctx.scopes', '', true);
  SET LOCAL ROLE myctx_runtime;

  INSERT INTO mcp.blob_uploads (
    user_id, actor, space, document_id, store_name, store_id, blob_id, s3_key,
    chunks_per_part, gen_id, gen_commitment,
    encrypted_dek, filename, reason, total_size_bytes, part_size_bytes, total_parts, expires_at
  )
  VALUES (
    v_alice_uid, 'test-client', 't_dom_alice', v_doc_id, 'primary', uuidv7(), uuidv7(), 'blobs/test',
    5, 1, v_hash,
    v_dek, repeat('b', 1020) || '.bin', 'Upload', 1024, 5242880, 1, now() + interval '1 hour'
  )
  RETURNING id INTO v_upload_id;

  UPDATE mcp.blob_uploads SET filename = 'résumé-東京.pdf' WHERE id = v_upload_id;

  FOREACH v_bad IN ARRAY ARRAY[
    '',
    '   ',
    ' leading.pdf',
    'trailing.pdf ',
    repeat('b', 1025),
    E'up\nload.pdf',
    E'up\rload.pdf',
    E'up\tload.pdf',
    'up' || chr(1) || '.pdf',
    'up' || chr(127) || '.pdf'
  ] LOOP
    v_state := NULL;
    BEGIN
      UPDATE mcp.blob_uploads SET filename = v_bad WHERE id = v_upload_id;
    EXCEPTION WHEN check_violation THEN v_state := SQLSTATE; END;
    ASSERT v_state = '23514', format('bad blob_uploads.filename %L must fail check_violation', v_bad);
  END LOOP;

  -- 9. Direct table CHECK verification as owner (bypasses RLS for 64-char space, and with
  --    BEFORE triggers disabled proves CHECK itself rejects untrimmed/unnormalized values).
  RESET ROLE;

  v_state := NULL;
  BEGIN
    INSERT INTO context.records (kind, space, title) VALUES ('document', repeat('s', 64), 'Too long space');
  EXCEPTION WHEN check_violation THEN v_state := SQLSTATE; END;
  ASSERT v_state = '23514', '64-char space must fail records_space_check';

  ALTER TABLE context.records DISABLE TRIGGER USER;
  ALTER TABLE context.record_versions DISABLE TRIGGER USER;

  v_state := NULL;
  BEGIN
    UPDATE context.records SET space = repeat('s', 64) WHERE id = v_doc_id;
  EXCEPTION WHEN check_violation THEN v_state := SQLSTATE; END;
  ASSERT v_state = '23514', '64-char space update must fail records_space_check';

  v_state := NULL;
  BEGIN
    UPDATE context.records SET title = ' untrimmed ' WHERE id = v_doc_id;
  EXCEPTION WHEN check_violation THEN v_state := SQLSTATE; END;
  ASSERT v_state = '23514', 'untrimmed title must fail records_title_check';

  v_state := NULL;
  BEGIN
    UPDATE context.records SET external_key = ' email:' || v_src_hex || ':x' WHERE id = v_doc_id;
  EXCEPTION WHEN check_violation THEN v_state := SQLSTATE; END;
  ASSERT v_state = '23514', 'untrimmed external_key must fail records_external_key_check';

  v_state := NULL;
  BEGIN
    UPDATE context.records SET tags = ARRAY['Upper'] WHERE id = v_doc_id;
  EXCEPTION WHEN check_violation THEN v_state := SQLSTATE; END;
  ASSERT v_state = '23514', 'uppercase ASCII tag must fail records_tags_check';

  v_state := NULL;
  BEGIN
    UPDATE context.records SET tags = ARRAY['Café'] WHERE id = v_doc_id;
  EXCEPTION WHEN check_violation THEN v_state := SQLSTATE; END;
  ASSERT v_state = '23514', 'uppercase Unicode tag must fail records_tags_check';

  v_state := NULL;
  BEGIN
    UPDATE context.records SET tags = ARRAY[' padded'] WHERE id = v_doc_id;
  EXCEPTION WHEN check_violation THEN v_state := SQLSTATE; END;
  ASSERT v_state = '23514', 'untrimmed tag must fail records_tags_check';

  v_state := NULL;
  BEGIN
    UPDATE context.records SET tags = ARRAY['ok', NULL] WHERE id = v_doc_id;
  EXCEPTION WHEN check_violation THEN v_state := SQLSTATE; END;
  ASSERT v_state = '23514', 'NULL tag element must fail records_tags_check';

  v_state := NULL;
  BEGIN
    UPDATE context.records SET tags = ARRAY[['a'], ['b']] WHERE id = v_doc_id;
  EXCEPTION WHEN check_violation THEN v_state := SQLSTATE; END;
  ASSERT v_state = '23514', '2-D tags array must fail records_tags_check';

  v_state := NULL;
  BEGIN
    UPDATE context.records SET title = ' untrimmed.pdf ' WHERE id = v_file_id;
  EXCEPTION WHEN check_violation THEN v_state := SQLSTATE; END;
  ASSERT v_state = '23514', 'untrimmed filename must fail its type';

  ALTER TABLE context.record_versions ENABLE TRIGGER USER;
  ALTER TABLE context.records ENABLE TRIGGER USER;

END $$;

ROLLBACK;

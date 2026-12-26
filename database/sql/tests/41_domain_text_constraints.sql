-- SQL Test Suite 41: Domain text CHECK constraint parity with domain/myctx-types.
BEGIN;

INSERT INTO context.users (username)
VALUES ('t_dom_alice'), (repeat('s', 63));

DO $$
DECLARE
  v_alice_uid  uuid := context.resolve_user_id('t_dom_alice');
  v_max_space  text := repeat('s', 63);
  v_max_uid    uuid := context.resolve_user_id(v_max_space);
  v_source_id  uuid;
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
  -- 1. Helper privileges: granted to myctx_user (and inherited by myctx_vault), denied to PUBLIC & myctx_mcp.
  ASSERT NOT pg_catalog.has_function_privilege('public', 'context.valid_tags(text[])', 'EXECUTE'),
    'PUBLIC must not execute context.valid_tags';
  ASSERT NOT pg_catalog.has_function_privilege('myctx_mcp', 'context.valid_tags(text[])', 'EXECUTE'),
    'myctx_mcp must not execute context.valid_tags';
  ASSERT pg_catalog.has_function_privilege('myctx_user', 'context.valid_tags(text[])', 'EXECUTE'),
    'myctx_user must execute context.valid_tags';
  ASSERT pg_catalog.has_function_privilege('myctx_vault', 'context.valid_tags(text[])', 'EXECUTE'),
    'myctx_vault must execute context.valid_tags';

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

  -- 3. Valid boundary writes under runtime capability role myctx_vault.
  SET LOCAL ROLE myctx_vault;
  PERFORM pg_catalog.set_config('myctx.scopes', 'console:full', true);
  PERFORM pg_catalog.set_config('myctx.user_id', v_max_uid::text, true);

  INSERT INTO context.documents (space, title, tags)
  VALUES (v_max_space, repeat('t', 300), v_50_tags)
  RETURNING id INTO v_doc_id;

  PERFORM pg_catalog.set_config('myctx.user_id', v_alice_uid::text, true);

  INSERT INTO ingest.sources (owner_user_id, aad_owner, name, kind, config, credentials_enc, credentials_nonce)
  VALUES (v_alice_uid, v_alice_uid::text, 'Constraint Mail', 'imap', '{}'::jsonb, '\x0102'::bytea, '012345678901'::bytea)
  RETURNING id INTO v_source_id;
  v_src_hex := replace(v_source_id::text, '-', '');

  -- Max-length import external_key (6 + 32 + 1 + 161 = 200 chars), Unicode title and tags.
  INSERT INTO context.documents (space, title, tags, external_key)
  VALUES (
    't_dom_alice',
    'Café Übung 東京',
    ARRAY['café', 'übung', 'привет', '東京', repeat('z', 64)],
    'email:' || v_src_hex || ':' || repeat('k', 161)
  )
  RETURNING id INTO v_doc_id;

  -- Empty tags array + NULL external_key.
  INSERT INTO context.documents (space, title, tags, external_key)
  VALUES ('t_dom_alice', 'Plain note', '{}'::text[], NULL)
  RETURNING id INTO v_doc_id;

  -- Valid document_keys boundary (200 chars and Unicode).
  ASSERT context.set_document_key(v_doc_id, repeat('u', 200)), '200-char user key must pass';
  ASSERT context.set_document_key(v_doc_id, 'café-東京-key'), 'Unicode user key must pass';

  -- Valid vault.files boundary (200 chars and Unicode).
  INSERT INTO vault.files (document_id, filename, mime_type, external_uri, checksum)
  VALUES (v_doc_id, repeat('f', 196) || '.pdf', 'application/pdf', 'blob:sha256/' || v_hash, v_hash)
  RETURNING id INTO v_file_id;
  UPDATE vault.files SET filename = 'résumé-東京.pdf' WHERE id = v_file_id;

  -- Valid ingest.imap_cursors boundary (200 chars and Unicode).
  INSERT INTO ingest.imap_cursors (source_id, folder, uidvalidity, last_uid)
  VALUES (v_source_id, repeat('m', 200), 1, 10),
         (v_source_id, 'Rechnungen/Büro/東京', 2, 20);

  -- 4. Runtime CHECK rejections on context.documents.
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
      INSERT INTO context.documents (space, title) VALUES ('t_dom_alice', v_bad);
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
      INSERT INTO context.documents (space, title, external_key)
      VALUES ('t_dom_alice', 'Bad key', v_bad);
    EXCEPTION WHEN check_violation THEN v_state := SQLSTATE; END;
    ASSERT v_state = '23514', format('bad external_key %L must fail check_violation', v_bad);
  END LOOP;

  -- Tags > 50, > 64 chars, or containing control chars rejected.
  v_state := NULL;
  BEGIN
    INSERT INTO context.documents (space, title, tags) VALUES ('t_dom_alice', 'Too many tags', v_51_tags);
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
      INSERT INTO context.documents (space, title, tags) VALUES ('t_dom_alice', 'Bad tag', ARRAY[v_bad]);
    EXCEPTION WHEN check_violation THEN v_state := SQLSTATE; END;
    ASSERT v_state = '23514', format('bad tag %L must fail check_violation', v_bad);
  END LOOP;

  -- 5. Runtime CHECK rejections on context.document_keys.key.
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
      PERFORM context.set_document_key(v_doc_id, v_bad);
    EXCEPTION WHEN check_violation THEN v_state := SQLSTATE; END;
    ASSERT v_state = '23514', format('bad document_keys.key %L must fail check_violation', v_bad);
  END LOOP;

  -- 6. Runtime CHECK rejections on vault.files.filename.
  FOREACH v_bad IN ARRAY ARRAY[
    '',
    '   ',
    repeat('f', 201),
    E'bad\nname.pdf',
    E'bad\rname.pdf',
    E'bad\tname.pdf',
    'bad' || chr(1) || '.pdf',
    'bad' || chr(127) || '.pdf'
  ] LOOP
    v_state := NULL;
    BEGIN
      UPDATE vault.files SET filename = v_bad WHERE id = v_file_id;
    EXCEPTION WHEN check_violation THEN v_state := SQLSTATE; END;
    ASSERT v_state = '23514', format('bad vault.files.filename %L must fail check_violation', v_bad);
  END LOOP;

  -- 7. Runtime CHECK rejections on ingest.imap_cursors.folder.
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
      INSERT INTO ingest.imap_cursors (source_id, folder, uidvalidity, last_uid)
      VALUES (v_source_id, v_bad, 1, 1);
    EXCEPTION WHEN check_violation THEN v_state := SQLSTATE; END;
    ASSERT v_state = '23514', format('bad imap_cursors.folder %L must fail check_violation', v_bad);
  END LOOP;

  -- 8. mcp.blob_uploads.filename valid edge cases and CHECK rejections as myctx_mcp.
  RESET ROLE;
  PERFORM pg_catalog.set_config('myctx.user_id', '', true);
  PERFORM pg_catalog.set_config('myctx.scopes', '', true);
  SET LOCAL ROLE myctx_mcp;

  INSERT INTO mcp.blob_uploads (
    user_id, actor, document_id, store_name, store_id, blob_id, s3_key,
    upload_mode, encryption_mode, chunks_per_part, gen_id, gen_commitment,
    encrypted_dek, filename, total_size_bytes, part_size_bytes, total_parts, expires_at
  )
  VALUES (
    v_alice_uid, 'test-client', v_doc_id, 'primary', uuidv7(), uuidv7(), 'blobs/test',
    'proxied', 'encrypted', 5, 1, v_hash,
    v_dek, repeat('b', 196) || '.bin', 1024, 5242880, 1, now() + interval '1 hour'
  )
  RETURNING id INTO v_upload_id;

  UPDATE mcp.blob_uploads SET filename = 'résumé-東京.pdf' WHERE id = v_upload_id;

  FOREACH v_bad IN ARRAY ARRAY[
    '',
    '   ',
    ' leading.pdf',
    'trailing.pdf ',
    repeat('b', 201),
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
    INSERT INTO context.documents (space, title) VALUES (repeat('s', 64), 'Too long space');
  EXCEPTION WHEN check_violation THEN v_state := SQLSTATE; END;
  ASSERT v_state = '23514', '64-char space must fail documents_space_check';

  ALTER TABLE context.documents DISABLE TRIGGER USER;
  ALTER TABLE vault.files DISABLE TRIGGER USER;

  v_state := NULL;
  BEGIN
    UPDATE context.documents SET space = repeat('s', 64) WHERE id = v_doc_id;
  EXCEPTION WHEN check_violation THEN v_state := SQLSTATE; END;
  ASSERT v_state = '23514', '64-char space update must fail documents_space_check';

  v_state := NULL;
  BEGIN
    UPDATE context.documents SET title = ' untrimmed ' WHERE id = v_doc_id;
  EXCEPTION WHEN check_violation THEN v_state := SQLSTATE; END;
  ASSERT v_state = '23514', 'untrimmed title must fail documents_title_check';

  v_state := NULL;
  BEGIN
    UPDATE context.documents SET external_key = ' email:' || v_src_hex || ':x' WHERE id = v_doc_id;
  EXCEPTION WHEN check_violation THEN v_state := SQLSTATE; END;
  ASSERT v_state = '23514', 'untrimmed external_key must fail documents_external_key_check';

  v_state := NULL;
  BEGIN
    UPDATE context.documents SET tags = ARRAY['Upper'] WHERE id = v_doc_id;
  EXCEPTION WHEN check_violation THEN v_state := SQLSTATE; END;
  ASSERT v_state = '23514', 'uppercase ASCII tag must fail documents_tags_check';

  v_state := NULL;
  BEGIN
    UPDATE context.documents SET tags = ARRAY['Café'] WHERE id = v_doc_id;
  EXCEPTION WHEN check_violation THEN v_state := SQLSTATE; END;
  ASSERT v_state = '23514', 'uppercase Unicode tag must fail documents_tags_check';

  v_state := NULL;
  BEGIN
    UPDATE context.documents SET tags = ARRAY[' padded'] WHERE id = v_doc_id;
  EXCEPTION WHEN check_violation THEN v_state := SQLSTATE; END;
  ASSERT v_state = '23514', 'untrimmed tag must fail documents_tags_check';

  v_state := NULL;
  BEGIN
    UPDATE context.documents SET tags = ARRAY['ok', NULL] WHERE id = v_doc_id;
  EXCEPTION WHEN check_violation THEN v_state := SQLSTATE; END;
  ASSERT v_state = '23514', 'NULL tag element must fail documents_tags_check';

  v_state := NULL;
  BEGIN
    UPDATE context.documents SET tags = ARRAY[['a'], ['b']] WHERE id = v_doc_id;
  EXCEPTION WHEN check_violation THEN v_state := SQLSTATE; END;
  ASSERT v_state = '23514', '2-D tags array must fail documents_tags_check';

  v_state := NULL;
  BEGIN
    UPDATE vault.files SET filename = ' untrimmed.pdf ' WHERE id = v_file_id;
  EXCEPTION WHEN check_violation THEN v_state := SQLSTATE; END;
  ASSERT v_state = '23514', 'untrimmed filename must fail files_filename_check';

  ALTER TABLE vault.files ENABLE TRIGGER USER;
  ALTER TABLE context.documents ENABLE TRIGGER USER;

  RAISE NOTICE 'PASS: 41_domain_text_constraints.sql';
END $$;

ROLLBACK;

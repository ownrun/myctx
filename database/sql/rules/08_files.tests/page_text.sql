-- The text of a file stays when the file is archived or replaced, because the server may not be able to read it
-- again. Extractor 2 is imported text.
BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/blob.sql
INSERT INTO context.users (username) VALUES ('page_alice');
DO $$
DECLARE
  file uuid;
  image uuid;
  first uuid;
  attempt record;
  state text;
  form text;
BEGIN
  PERFORM set_config('myctx.user_id', context.resolve_user_id('page_alice')::text, true),
    set_config('myctx.scopes', 'console:full', true);
  SET LOCAL ROLE myctx_user;
  file := context.add_record('file', 'page_alice', 'scan.pdf', p_mime => 'application/pdf', p_checksum => pg_temp.blob('scan'));
  image := context.add_record('file', 'page_alice', 'scan.png', p_mime => 'image/png', p_checksum => pg_temp.blob('image'));
  first := pg_temp.current_version(file);

  -- The text of the file itself replaces the imported one.
  PERFORM pg_temp.page(file, 1, 'imported', 2), pg_temp.page(file, 1, 'extracted'), pg_temp.page(file, 1, 'imported again', 2);
  IF (SELECT string_agg(body, ',' ORDER BY extractor) FROM context.record_pages) IS DISTINCT FROM 'extracted,imported again' THEN
    RAISE EXCEPTION 'FAIL: the first imported text stayed';
  END IF;
  UPDATE context.records SET archived_at = now() WHERE id = file;
  FOREACH form IN ARRAY ARRAY['', 'on'] LOOP
    PERFORM set_config('myctx.keyword_search', form, true);
    IF EXISTS (SELECT FROM context.record_pages) THEN RAISE EXCEPTION 'FAIL: the text of an archived file is visible'; END IF;
  END LOOP;
  PERFORM set_config('myctx.keyword_search', '', true);
  UPDATE context.records SET archived_at = NULL WHERE id = file;
  IF (SELECT string_agg(body, ',' ORDER BY extractor) FROM context.record_pages) IS DISTINCT FROM 'extracted,imported again' THEN
    RAISE EXCEPTION 'FAIL: archiving the file lost its text';
  END IF;

  -- With new contents the text stays with the earlier version, hidden, and comes back with it.
  PERFORM pg_temp.replace_file(file, 'application/pdf', pg_temp.blob('better scan'));
  FOREACH form IN ARRAY ARRAY['', 'on'] LOOP
    PERFORM set_config('myctx.keyword_search', form, true);
    IF EXISTS (SELECT FROM context.record_pages) THEN RAISE EXCEPTION 'FAIL: the text of an earlier version is visible'; END IF;
  END LOOP;
  PERFORM set_config('myctx.keyword_search', '', true);
  PERFORM pg_temp.page(file, 1, 'second');
  PERFORM context.restore_version(file, r.revision, first) FROM context.records r WHERE r.id = file;
  IF (SELECT string_agg(body, ',' ORDER BY extractor) FROM context.record_pages) IS DISTINCT FROM 'extracted,imported again' THEN
    RAISE EXCEPTION 'FAIL: the text did not come back with its version';
  END IF;

  -- Pages belong to the current version of a file with text, and name its record.
  FOR attempt IN SELECT * FROM (VALUES
    ('an earlier version', first, file, '42501'),
    ('an image', pg_temp.current_version(image), image, '42501'),
    ('the record of another version', pg_temp.current_version(file), image, '42501'),
    ('the current version', pg_temp.current_version(file), file, NULL)
  ) c (what, version_id, record_id, expected) LOOP
    state := NULL;
    BEGIN
      INSERT INTO context.record_pages (version_id, record_id, extractor, page_no, body)
        VALUES (attempt.version_id, attempt.record_id, 1, 7, 'x');
    EXCEPTION WHEN insufficient_privilege OR check_violation OR foreign_key_violation THEN state := SQLSTATE;
    END;
    -- The trigger that waits for a replaced file runs before the policy.
    IF (state IS NULL) <> (attempt.expected IS NULL) THEN
      RAISE EXCEPTION 'FAIL: a page of % gave %', attempt.what, state;
    END IF;
  END LOOP;
  RESET ROLE;
  -- The table says so too, for code with owner rights.
  state := NULL;
  BEGIN
    INSERT INTO context.record_pages (version_id, record_id, extractor, page_no, body)
      VALUES (pg_temp.current_version(file), image, 1, 8, 'x');
  EXCEPTION WHEN foreign_key_violation THEN state := SQLSTATE;
  END;
  IF state IS NULL THEN RAISE EXCEPTION 'FAIL: a page names another record than its version'; END IF;

  -- A sensitive file keeps no text, also not hidden with an earlier version or while it is archived.
  IF (SELECT count(DISTINCT version_id) FROM context.record_pages WHERE record_id = file) < 3 THEN
    RAISE EXCEPTION 'FAIL: earlier versions have no text to delete';
  END IF;
  SET LOCAL ROLE myctx_user;
  UPDATE context.records SET archived_at = now() WHERE id = file;
  PERFORM pg_temp.sensitive(file);
  RESET ROLE;
  IF EXISTS (SELECT FROM context.record_pages WHERE record_id = file) THEN
    RAISE EXCEPTION 'FAIL: the text of a sensitive file is left';
  END IF;
END;
$$;
ROLLBACK;

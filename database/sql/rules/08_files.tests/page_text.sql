-- The server can read a file again, but it cannot recreate imported text (extractor 2).
BEGIN;
\ir ../../helpers/files.sql
\ir ../../helpers/blob.sql
INSERT INTO context.users (username) VALUES ('page_alice');
DO $$
DECLARE
  doc uuid;
  file uuid;
  found integer[];
BEGIN
  PERFORM set_config('myctx.user_id', context.resolve_user_id('page_alice')::text, true),
    set_config('myctx.scopes', 'console:full', true);
  INSERT INTO context.documents (space, title) VALUES ('page_alice', 'Scans') RETURNING id INTO doc;
  file := vault.save_file(doc, 'scan.pdf', 'application/pdf', pg_temp.blob('scan'));
  INSERT INTO vault.file_pages (file_id, checksum, extractor, page_no, body)
  SELECT id, checksum, 1, 1, 'extracted' FROM pg_temp.files WHERE id = file;
  INSERT INTO vault.file_pages (file_id, checksum, extractor, page_no, body)
  SELECT id, checksum, 2, 1, 'imported' FROM pg_temp.files WHERE id = file;

  SET LOCAL ROLE myctx_user;
  UPDATE vault.entries SET archived_at = now() WHERE id = (SELECT entry_id FROM vault.file_versions WHERE id = file);
  IF EXISTS (SELECT FROM vault.file_pages) THEN RAISE EXCEPTION 'the text of an archived file is visible'; END IF;
  UPDATE vault.entries SET archived_at = NULL WHERE id = (SELECT entry_id FROM vault.file_versions WHERE id = file);
  SELECT array_agg(extractor) INTO found FROM vault.file_pages WHERE file_id = file;
  IF found IS DISTINCT FROM ARRAY[2] THEN
    RAISE EXCEPTION 'expected only the imported text after a restore, found %', found;
  END IF;

  -- A replaced version never comes back, so its text goes.
  PERFORM vault.save_file(doc, 'scan.pdf', 'application/pdf', pg_temp.blob('better scan'), p_replaces => file);
  RESET ROLE;
  IF EXISTS (SELECT FROM vault.file_pages WHERE file_id = file) THEN
    RAISE EXCEPTION 'a replaced version kept its text';
  END IF;
END;
$$;
ROLLBACK;

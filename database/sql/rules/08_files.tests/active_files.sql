-- File sizes and the view of active files (`vault.active_files`)
-- Verifies sizes above i32::MAX, view column order,
-- `security_invoker = true`, static role grants, archive filtering, and RLS isolation.

BEGIN;

INSERT INTO context.users (username) VALUES ('b_alice'), ('b_bob'), ('b_carol');

DO $$
DECLARE
  v_alice_uid    UUID := context.resolve_user_id('b_alice');
  v_carol_uid    UUID := context.resolve_user_id('b_carol');
  v_cols         TEXT[];
  v_expected     TEXT[] := ARRAY[
    'id', 'document_id', 'filename', 'description', 'mime_type', 'external_uri',
    'size_bytes', 'checksum', 'created_by', 'created_at'
  ];
  v_reloptions   TEXT[];
  v_document_id      UUID;
  v_file_s3_id   UUID;
  v_file_arch_id UUID;
  v_size_bytes   BIGINT;
  v_cnt          INTEGER;
  v_blocked      BOOLEAN;
BEGIN
  -- 1. Verify exact column order on vault.active_files
  SELECT array_agg(a.attname ORDER BY a.attnum)
  INTO v_cols
  FROM pg_catalog.pg_attribute a
  JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
  JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
  WHERE n.nspname = 'vault'
    AND c.relname = 'active_files'
    AND a.attnum > 0
    AND NOT a.attisdropped;

  IF v_cols IS DISTINCT FROM v_expected THEN
    RAISE EXCEPTION 'FAIL: vault.active_files column order mismatch: got %, expected %', v_cols, v_expected;
  END IF;

  -- 2. Verify security_invoker = true is preserved on vault.active_files
  SELECT c.reloptions
  INTO v_reloptions
  FROM pg_catalog.pg_class c
  JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
  WHERE n.nspname = 'vault'
    AND c.relname = 'active_files';

  IF v_reloptions IS NULL OR NOT ('security_invoker=true' = ANY(v_reloptions)) THEN
    RAISE EXCEPTION 'FAIL: vault.active_files missing security_invoker=true (reloptions=%)', v_reloptions;
  END IF;

  -- 3. Verify static role privileges on vault.active_files
  IF NOT pg_catalog.has_table_privilege('myctx_user', 'vault.active_files', 'SELECT') THEN
    RAISE EXCEPTION 'FAIL: myctx_user lacks SELECT on vault.active_files';
  END IF;

  -- 4. Insert documents and vault.files as b_alice (scoped vault+context access)
  SET LOCAL ROLE myctx_user;
  PERFORM pg_catalog.set_config('myctx.user_id', v_alice_uid::text, true);
  PERFORM pg_catalog.set_config('myctx.scopes', 'console:full', true);
  PERFORM pg_catalog.set_config('myctx.actor', 's3-phase1-test', true);
  PERFORM pg_catalog.set_config('myctx.reason', 'verify file sizes', true);

  INSERT INTO context.documents (space, title, body, tags)
  VALUES ('b_alice', 'Large Family Video Archive', 'Stored in named S3 store.', ARRAY['archive'])
  RETURNING id INTO v_document_id;

  -- 4a. More than 4 GiB. The size comes from the contents, not from the caller.
  PERFORM vault.add_blob(repeat('a', 64), 5368709120, 'store:myb2/v1/01950a1b-0000-7000-8000-000000000001');
  INSERT INTO vault.files (document_id, filename, mime_type, checksum, size_bytes)
  VALUES (v_document_id, 'family-2026.mp4', 'video/mp4', repeat('A', 64), 1)
  RETURNING id, size_bytes INTO v_file_s3_id, v_size_bytes;
  IF v_size_bytes IS DISTINCT FROM 5368709120 THEN
    RAISE EXCEPTION 'FAIL: expected the size of the contents, got %', v_size_bytes;
  END IF;

  -- 4b. An empty file
  PERFORM vault.add_blob(repeat('b', 64), 0, 'store:myb2/v1/01950a1b-0000-7000-8000-000000000002');
  INSERT INTO vault.files (document_id, filename, mime_type, checksum)
  VALUES (v_document_id, 'empty.txt', 'text/plain', repeat('b', 64));

  -- 4c. Archive the third row to verify vault.active_files hides archived rows
  INSERT INTO vault.files (document_id, filename, mime_type, external_uri)
  VALUES (v_document_id, 'scan.pdf', 'application/pdf', 'paperless:doc/1')
  RETURNING id INTO v_file_arch_id;
  UPDATE vault.files SET archived_at = now() WHERE id = v_file_arch_id;

  -- 5. A file cannot name contents that do not exist
  v_blocked := FALSE;
  BEGIN
    INSERT INTO vault.files (document_id, filename, mime_type, checksum)
    VALUES (v_document_id, 'missing.bin', 'application/octet-stream', repeat('c', 64));
  EXCEPTION WHEN foreign_key_violation THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: a file without contents was accepted';
  END IF;

  SELECT count(*) INTO v_cnt FROM vault.active_files WHERE document_id = v_document_id;
  IF v_cnt <> 2 THEN
    RAISE EXCEPTION 'FAIL: expected 2 active files for b_alice document, got %', v_cnt;
  END IF;

  -- 6. Verify RLS isolation via security_invoker on vault.active_files for b_carol (different vault user)
  PERFORM pg_catalog.set_config('myctx.user_id', v_carol_uid::text, true);
  SELECT count(*) INTO v_cnt FROM vault.active_files WHERE document_id = v_document_id;
  IF v_cnt <> 0 THEN
    RAISE EXCEPTION 'FAIL: b_carol saw % rows in b_alice private vault.active_files', v_cnt;
  END IF;

  -- 7. No vault:read, no rows, also for the owner
  PERFORM pg_catalog.set_config('myctx.user_id', v_alice_uid::text, true);
  PERFORM pg_catalog.set_config('myctx.scopes', 'context:read', true);
  SELECT count(*) INTO v_cnt FROM vault.active_files;
  IF v_cnt <> 0 THEN
    RAISE EXCEPTION 'FAIL: a token without vault:read saw % vault.active_files', v_cnt;
  END IF;

END $$;

ROLLBACK;

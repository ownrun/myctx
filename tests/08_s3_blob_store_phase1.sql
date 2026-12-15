-- SQL Test Suite 08: RFC 0006 Phase 1 (`vault.files.external_size_bytes` & `vault.active_files`)
-- Verifies BIGINT storage (> i32::MAX), CHECK constraint (>= 0), view column order,
-- `security_invoker = true`, static role grants, archive filtering, and RLS isolation.
-- Transactional: rolls back cleanly leaving zero rows or roles behind.

BEGIN;

-- Ensure static roles & grants exist inside this rolled-back test transaction
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'lifecontext_user') THEN
    CREATE ROLE lifecontext_user NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'lifecontext_vault') THEN
    CREATE ROLE lifecontext_vault NOLOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'lifecontext_mcp') THEN
    CREATE ROLE lifecontext_mcp LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
  END IF;
  GRANT lifecontext_user  TO lifecontext_vault WITH INHERIT TRUE, SET FALSE, ADMIN FALSE;
  GRANT lifecontext_user  TO lifecontext_mcp   WITH INHERIT FALSE, SET TRUE, ADMIN FALSE;
  GRANT lifecontext_vault TO lifecontext_mcp   WITH INHERIT FALSE, SET TRUE, ADMIN FALSE;
  PERFORM context.grant_static_roles();
END $$;

INSERT INTO context.users (username, display_name, enabled)
VALUES
  ('b_alice', 'Alice', TRUE),
  ('b_bob',   'Bob',   TRUE),
  ('b_carol', 'Carol', TRUE);

DO $$
DECLARE
  v_alice_uid    UUID := context.resolve_user_id('b_alice');
  v_bob_uid      UUID := context.resolve_user_id('b_bob');
  v_carol_uid    UUID := context.resolve_user_id('b_carol');
  v_cols         TEXT[];
  v_expected     TEXT[] := ARRAY[
    'id', 'item_id', 'filename', 'description', 'mime_type', 'external_uri',
    'has_data', 'size_bytes', 'checksum', 'created_by', 'created_at',
    'external_size_bytes'
  ];
  v_reloptions   TEXT[];
  v_item_id      UUID;
  v_file_s3_id   UUID;
  v_file_arch_id UUID;
  v_ext_size     BIGINT;
  v_size_bytes   INTEGER;
  v_has_data     BOOLEAN;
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
  IF NOT pg_catalog.has_table_privilege('lifecontext_vault', 'vault.active_files', 'SELECT') THEN
    RAISE EXCEPTION 'FAIL: lifecontext_vault lacks SELECT on vault.active_files';
  END IF;
  IF pg_catalog.has_table_privilege('lifecontext_user', 'vault.active_files', 'SELECT') THEN
    RAISE EXCEPTION 'FAIL: lifecontext_user must NOT have SELECT on vault.active_files';
  END IF;

  -- 4. Insert items and vault.files as b_alice (scoped vault+context access)
  SET LOCAL ROLE lifecontext_vault;
  PERFORM pg_catalog.set_config('lifecontext.user_id', v_alice_uid::text, true);
  PERFORM pg_catalog.set_config('lifecontext.scopes', 'console:full', true);
  PERFORM pg_catalog.set_config('lifecontext.actor', 's3-phase1-test', true);
  PERFORM pg_catalog.set_config('lifecontext.reason', 'verify external_size_bytes', true);

  INSERT INTO context.items (space, title, body, tags)
  VALUES ('b_alice', 'Large Family Video Archive', 'Stored in named S3 store.', ARRAY['archive'])
  RETURNING id INTO v_item_id;

  -- 4a. Multi-GiB BIGINT (> i32::MAX) external_size_bytes with store:<name>/v1/<uuidv7>
  INSERT INTO vault.files (
    item_id, filename, mime_type, external_uri, checksum, external_size_bytes
  ) VALUES (
    v_item_id,
    'family-2026.mp4',
    'video/mp4',
    'store:myb2/v1/01950a1b-0000-7000-8000-000000000001',
    '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
    5368709120
  ) RETURNING id INTO v_file_s3_id;

  -- 4b. Zero-byte external_size_bytes is allowed
  INSERT INTO vault.files (
    item_id, filename, mime_type, external_uri, checksum, external_size_bytes
  ) VALUES (
    v_item_id,
    'empty.txt',
    'text/plain',
    'store:myb2/v1/01950a1b-0000-7000-8000-000000000002',
    'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    0
  );

  -- 4c. NULL external_size_bytes (legacy/pre-migration external row) is allowed
  INSERT INTO vault.files (
    item_id, filename, mime_type, external_uri, checksum, external_size_bytes
  ) VALUES (
    v_item_id,
    'legacy-scan.pdf',
    'application/pdf',
    'blob:sha256/fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210',
    'fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210',
    NULL
  ) RETURNING id INTO v_file_arch_id;

  -- Archive the third row to verify vault.active_files hides archived rows
  UPDATE vault.files SET archived_at = now() WHERE id = v_file_arch_id;

  -- 4d. Negative external_size_bytes must be rejected by CHECK constraint
  v_blocked := FALSE;
  BEGIN
    INSERT INTO vault.files (
      item_id, filename, mime_type, external_uri, checksum, external_size_bytes
    ) VALUES (
      v_item_id,
      'negative.bin',
      'application/octet-stream',
      'store:myb2/v1/01950a1b-0000-7000-8000-000000000003',
      'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
      -1
    );
  EXCEPTION WHEN check_violation THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: negative external_size_bytes was not rejected by CHECK constraint';
  END IF;

  -- 5. Verify projection via vault.active_files
  SELECT has_data, size_bytes, external_size_bytes
  INTO v_has_data, v_size_bytes, v_ext_size
  FROM vault.active_files
  WHERE id = v_file_s3_id;

  IF v_has_data IS DISTINCT FROM FALSE OR v_size_bytes IS NOT NULL OR v_ext_size <> 5368709120 THEN
    RAISE EXCEPTION 'FAIL: unexpected active_files values (has_data=%, size_bytes=%, external_size_bytes=%)',
      v_has_data, v_size_bytes, v_ext_size;
  END IF;

  SELECT count(*) INTO v_cnt FROM vault.active_files WHERE item_id = v_item_id;
  IF v_cnt <> 2 THEN
    RAISE EXCEPTION 'FAIL: expected 2 active files for b_alice item, got %', v_cnt;
  END IF;

  -- 6. Verify RLS isolation via security_invoker on vault.active_files for b_carol (different vault user)
  PERFORM pg_catalog.set_config('lifecontext.user_id', v_carol_uid::text, true);
  SELECT count(*) INTO v_cnt FROM vault.active_files WHERE item_id = v_item_id;
  IF v_cnt <> 0 THEN
    RAISE EXCEPTION 'FAIL: b_carol saw % rows in b_alice private vault.active_files', v_cnt;
  END IF;

  -- 7. Verify non-vault lifecontext_user cannot read vault.active_files
  SET LOCAL ROLE lifecontext_user;
  PERFORM pg_catalog.set_config('lifecontext.user_id', v_bob_uid::text, true);
  v_blocked := FALSE;
  BEGIN
    PERFORM 1 FROM vault.active_files LIMIT 1;
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: lifecontext_user was allowed to SELECT vault.active_files';
  END IF;

  RAISE NOTICE 'PASS: Test Suite 08 (RFC 0006 Phase 1 external_size_bytes & vault.active_files)';
END $$;

ROLLBACK;

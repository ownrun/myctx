-- SQL Test Suite 09: RFC 0006 Phase 2 (`mcp.blob_uploads`, `mcp.blob_upload_parts`,
-- `mcp.check_file_published`, `context.assert_upload_publishable`, static role grants).
-- Verifies CHECK constraints, state-machine lifecycles, partial unique cap-hash index,
-- ON DELETE CASCADE, SECURITY DEFINER RPC semantics, and strict role privilege isolation.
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
  ('u_alice', 'Alice', TRUE),
  ('u_bob',   'Bob',   TRUE);

DO $$
DECLARE
  v_alice_uid   UUID := context.resolve_user_id('u_alice');
  v_bob_uid     UUID := context.resolve_user_id('u_bob');
  v_store_id    UUID := uuidv7();
  v_item_id     UUID;
  v_upload_id   UUID;
  v_file_id     UUID;
  v_blob_id     UUID := uuidv7();
  v_ext_uri     TEXT := 'store:myb2/v1/' || v_blob_id::text;
  v_s3_key      TEXT := 'prod/blobs/aa/bb/' || v_blob_id::text;
  v_commitment  TEXT := repeat('a', 64);
  v_sha256      TEXT := repeat('b', 64);
  v_dek_72      BYTEA := decode(repeat('11', 72), 'hex');
  v_dek_71      BYTEA := decode(repeat('11', 71), 'hex');
  v_chk_106     BYTEA := decode('0001' || repeat('22', 104), 'hex');
  v_cap_hash    BYTEA := decode(repeat('cc', 32), 'hex');
  v_abort_id    UUID;
  v_abort_fid   UUID;
  v_abort_bid   UUID := uuidv7();
  v_abort_uri   TEXT := 'store:myb2/v1/' || v_abort_bid::text;
  v_retry_id    UUID;
  v_blocked     BOOLEAN;
  v_res         BOOLEAN;
  v_cnt         INTEGER;
  v_priv        TEXT;
  v_tbl         TEXT;
  v_role        TEXT;
BEGIN
  -- 1. Verify static role privilege boundaries via catalog checks
  FOREACH v_tbl IN ARRAY ARRAY['mcp.blob_uploads', 'mcp.blob_upload_parts'] LOOP
    IF NOT pg_catalog.has_table_privilege('lifecontext_mcp', v_tbl, 'SELECT, INSERT, UPDATE, DELETE') THEN
      RAISE EXCEPTION 'FAIL: lifecontext_mcp lacks SELECT/INSERT/UPDATE/DELETE on %', v_tbl;
    END IF;
    FOREACH v_role IN ARRAY ARRAY['lifecontext_user', 'lifecontext_vault'] LOOP
      FOREACH v_priv IN ARRAY ARRAY['SELECT', 'INSERT', 'UPDATE', 'DELETE'] LOOP
        IF pg_catalog.has_table_privilege(v_role, v_tbl, v_priv) THEN
          RAISE EXCEPTION 'FAIL: % must NOT have % privilege on %', v_role, v_priv, v_tbl;
        END IF;
      END LOOP;
    END LOOP;
  END LOOP;

  IF NOT pg_catalog.has_function_privilege('lifecontext_mcp', 'mcp.check_file_published(uuid, text)', 'EXECUTE') THEN
    RAISE EXCEPTION 'FAIL: lifecontext_mcp lacks EXECUTE on mcp.check_file_published';
  END IF;
  IF pg_catalog.has_function_privilege('lifecontext_mcp', 'context.assert_upload_publishable(uuid, text)', 'EXECUTE') THEN
    RAISE EXCEPTION 'FAIL: lifecontext_mcp must NOT have EXECUTE on context.assert_upload_publishable';
  END IF;
  FOREACH v_role IN ARRAY ARRAY['lifecontext_user', 'lifecontext_vault'] LOOP
    IF pg_catalog.has_function_privilege(v_role, 'mcp.check_file_published(uuid, text)', 'EXECUTE') THEN
      RAISE EXCEPTION 'FAIL: % must NOT have EXECUTE on mcp.check_file_published', v_role;
    END IF;
    IF NOT pg_catalog.has_function_privilege(v_role, 'context.assert_upload_publishable(uuid, text)', 'EXECUTE') THEN
      RAISE EXCEPTION 'FAIL: % lacks EXECUTE on context.assert_upload_publishable', v_role;
    END IF;
  END LOOP;

  -- 2. Create a real item for u_alice as lifecontext_vault so we can publish a vault.files row later
  SET LOCAL ROLE lifecontext_vault;
  PERFORM pg_catalog.set_config('lifecontext.user_id', v_alice_uid::text, true);
  PERFORM pg_catalog.set_config('lifecontext.scopes', 'console:full', true);
  PERFORM pg_catalog.set_config('lifecontext.actor', 'p2-sql-test', true);
  PERFORM pg_catalog.set_config('lifecontext.reason', 'seed item for upload test', true);

  INSERT INTO context.items (space, title, body, tags)
  VALUES ('u_alice', 'Multipart Test Item', 'Phase 2 upload lifecycle test.', ARRAY['test'])
  RETURNING id INTO v_item_id;

  -- Verify lifecontext_vault gets 42501 calling mcp.check_file_published and touching mcp.blob_uploads
  v_blocked := FALSE;
  BEGIN
    PERFORM mcp.check_file_published(uuidv7(), v_ext_uri);
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: lifecontext_vault was allowed to call mcp.check_file_published';
  END IF;

  v_blocked := FALSE;
  BEGIN
    PERFORM 1 FROM mcp.blob_uploads LIMIT 1;
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: lifecontext_vault was allowed to SELECT mcp.blob_uploads';
  END IF;

  -- Verify lifecontext_user also gets 42501 calling mcp.check_file_published and touching mcp.blob_upload_parts
  SET LOCAL ROLE lifecontext_user;
  PERFORM pg_catalog.set_config('lifecontext.user_id', v_bob_uid::text, true);

  v_blocked := FALSE;
  BEGIN
    PERFORM mcp.check_file_published(uuidv7(), v_ext_uri);
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: lifecontext_user was allowed to call mcp.check_file_published';
  END IF;

  v_blocked := FALSE;
  BEGIN
    PERFORM 1 FROM mcp.blob_upload_parts LIMIT 1;
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: lifecontext_user was allowed to SELECT mcp.blob_upload_parts';
  END IF;

  -- 3. Switch to lifecontext_mcp and verify context.assert_upload_publishable is denied (42501)
  SET LOCAL ROLE lifecontext_mcp;
  v_blocked := FALSE;
  BEGIN
    PERFORM context.assert_upload_publishable(uuidv7(), v_ext_uri);
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: lifecontext_mcp was allowed to call context.assert_upload_publishable';
  END IF;

  -- 4. Full valid lifecycle: initializing -> open -> part 1 lease/commit -> part 2 lease/commit
  --    -> completing -> object_committed -> published
  INSERT INTO mcp.blob_uploads (
    user_id, actor, item_id, capability_token_hash,
    store_name, store_id, blob_id, s3_key,
    upload_mode, encryption_mode, chunks_per_part,
    gen_id, gen_commitment, encrypted_dek,
    filename, declared_mime_type,
    total_size_bytes, part_size_bytes, total_parts,
    expires_at
  ) VALUES (
    v_alice_uid, 'claude-mcp', v_item_id, v_cap_hash,
    'myb2', v_store_id, v_blob_id, v_s3_key,
    'proxied', 'encrypted', 16,
    1, v_commitment, v_dek_72,
    'archive.pdf', 'application/pdf',
    25000000, 16777216, 2,
    now() + interval '24 hours'
  ) RETURNING id, file_id INTO v_upload_id, v_file_id;

  -- 4a. Duplicate live session with same capability_token_hash must be blocked by uq_mcp_blob_uploads_cap_hash
  v_blocked := FALSE;
  BEGIN
    INSERT INTO mcp.blob_uploads (
      user_id, actor, item_id, capability_token_hash,
      store_name, store_id, blob_id, s3_key,
      upload_mode, encryption_mode, chunks_per_part,
      gen_id, gen_commitment, encrypted_dek,
      filename, total_size_bytes, part_size_bytes, total_parts, expires_at
    ) VALUES (
      v_alice_uid, 'claude-mcp', v_item_id, v_cap_hash,
      'myb2', v_store_id, uuidv7(), 'prod/blobs/00/01/dup',
      'proxied', 'encrypted', 16,
      1, v_commitment, v_dek_72,
      'dup.pdf', 1000, 16777216, 1, now() + interval '24 hours'
    );
  EXCEPTION WHEN unique_violation THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: uq_mcp_blob_uploads_cap_hash allowed duplicate live session';
  END IF;

  -- 4b. Active lease while status = 'initializing' must fail CHECK
  v_blocked := FALSE;
  BEGIN
    UPDATE mcp.blob_uploads
    SET in_flight_part = 1,
        in_flight_attempt_id = uuidv7(),
        in_flight_lease_epoch = 1,
        in_flight_until = now() + interval '5 minutes'
    WHERE id = v_upload_id;
  EXCEPTION WHEN check_violation THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: active lease was allowed while status = initializing';
  END IF;

  -- 4c. initializing -> open
  UPDATE mcp.blob_uploads
  SET status = 'open', s3_upload_id = 'mpu-upload-1', updated_at = now()
  WHERE id = v_upload_id;

  -- Verify context.assert_upload_publishable returns FALSE while status = 'open'
  SET LOCAL ROLE lifecontext_vault;
  PERFORM pg_catalog.set_config('lifecontext.user_id', v_alice_uid::text, true);
  SELECT context.assert_upload_publishable(v_file_id, v_ext_uri) INTO v_res;
  IF v_res IS DISTINCT FROM FALSE THEN
    RAISE EXCEPTION 'FAIL: assert_upload_publishable returned % on status = open', v_res;
  END IF;
  SET LOCAL ROLE lifecontext_mcp;

  -- 4d. Reject in_flight_part IS NULL when in_flight_attempt_id / in_flight_until are non-NULL
  --     (guards against SQL 3-valued logic UNKNOWN passing CHECK!)
  v_blocked := FALSE;
  BEGIN
    UPDATE mcp.blob_uploads
    SET in_flight_part = NULL,
        in_flight_attempt_id = uuidv7(),
        in_flight_lease_epoch = 1,
        in_flight_until = now() + interval '5 minutes'
    WHERE id = v_upload_id;
  EXCEPTION WHEN check_violation THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: NULL in_flight_part with active attempt_id/until bypassed CHECK';
  END IF;

  -- 4e. Reject in_flight_part != next_part_number
  v_blocked := FALSE;
  BEGIN
    UPDATE mcp.blob_uploads
    SET in_flight_part = 2,
        in_flight_attempt_id = uuidv7(),
        in_flight_lease_epoch = 1,
        in_flight_until = now() + interval '5 minutes'
    WHERE id = v_upload_id;
  EXCEPTION WHEN check_violation THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: in_flight_part != next_part_number was not rejected';
  END IF;

  -- 4f. Reject in_flight_lease_epoch = 0 while lease held
  v_blocked := FALSE;
  BEGIN
    UPDATE mcp.blob_uploads
    SET in_flight_part = 1,
        in_flight_attempt_id = uuidv7(),
        in_flight_lease_epoch = 0,
        in_flight_until = now() + interval '5 minutes'
    WHERE id = v_upload_id;
  EXCEPTION WHEN check_violation THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: in_flight_lease_epoch = 0 while lease held was not rejected';
  END IF;

  -- 4g. Valid lease claim for part 1
  UPDATE mcp.blob_uploads
  SET in_flight_part = 1,
      in_flight_attempt_id = uuidv7(),
      in_flight_lease_epoch = in_flight_lease_epoch + 1,
      in_flight_until = now() + interval '5 minutes',
      updated_at = now()
  WHERE id = v_upload_id;

  -- 4h. Commit part 1 into mcp.blob_upload_parts + advance cursor with 106B sha256_checkpoint
  INSERT INTO mcp.blob_upload_parts (upload_id, part_number, etag, plaintext_bytes, ciphertext_bytes)
  VALUES (v_upload_id, 1, '"etag-part-1"', 16777216, 16777856);

  UPDATE mcp.blob_uploads
  SET next_part_number = 2,
      resolved_mime_type = 'application/pdf',
      sha256_checkpoint = v_chk_106,
      in_flight_part = NULL,
      in_flight_attempt_id = NULL,
      in_flight_until = NULL,
      updated_at = now()
  WHERE id = v_upload_id;

  -- 4i. Reject setting BOTH sha256_checkpoint and computed_sha256 non-NULL
  v_blocked := FALSE;
  BEGIN
    UPDATE mcp.blob_uploads
    SET computed_sha256 = v_sha256
    WHERE id = v_upload_id;
  EXCEPTION WHEN check_violation THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: simultaneous non-NULL sha256_checkpoint and computed_sha256 was not rejected';
  END IF;

  -- 4j. Reject transitioning to completing before all parts uploaded
  v_blocked := FALSE;
  BEGIN
    UPDATE mcp.blob_uploads
    SET status = 'completing'
    WHERE id = v_upload_id;
  EXCEPTION WHEN check_violation THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: status = completing was allowed before all parts uploaded';
  END IF;

  -- 4k. Valid lease claim & commit for final part 2
  UPDATE mcp.blob_uploads
  SET in_flight_part = 2,
      in_flight_attempt_id = uuidv7(),
      in_flight_lease_epoch = in_flight_lease_epoch + 1,
      in_flight_until = now() + interval '5 minutes',
      updated_at = now()
  WHERE id = v_upload_id;

  INSERT INTO mcp.blob_upload_parts (upload_id, part_number, etag, plaintext_bytes, ciphertext_bytes)
  VALUES (v_upload_id, 2, '"etag-part-2"', 8222784, 8223264);

  UPDATE mcp.blob_uploads
  SET next_part_number = 3,
      sha256_checkpoint = NULL,
      computed_sha256 = v_sha256,
      in_flight_part = NULL,
      in_flight_attempt_id = NULL,
      in_flight_until = NULL,
      updated_at = now()
  WHERE id = v_upload_id;

  -- 4l. open -> completing -> object_committed
  UPDATE mcp.blob_uploads
  SET status = 'completing', updated_at = now()
  WHERE id = v_upload_id;

  UPDATE mcp.blob_uploads
  SET status = 'object_committed', s3_etag = '"etag-final-2"', updated_at = now()
  WHERE id = v_upload_id;

  -- 5. Verify context.assert_upload_publishable at status = 'object_committed'
  -- 5a. Owner as lifecontext_vault -> TRUE (exact match), FALSE (mismatched URI or file_id)
  SET LOCAL ROLE lifecontext_vault;
  PERFORM pg_catalog.set_config('lifecontext.user_id', v_alice_uid::text, true);
  SELECT context.assert_upload_publishable(v_file_id, v_ext_uri) INTO v_res;
  IF v_res IS DISTINCT FROM TRUE THEN
    RAISE EXCEPTION 'FAIL: assert_upload_publishable returned % for owner at object_committed (vault)', v_res;
  END IF;
  SELECT context.assert_upload_publishable(v_file_id, 'store:other/v1/' || v_blob_id::text) INTO v_res;
  IF v_res IS DISTINCT FROM FALSE THEN
    RAISE EXCEPTION 'FAIL: assert_upload_publishable returned % for mismatched external_uri', v_res;
  END IF;

  -- 5b. Owner as lifecontext_user -> TRUE
  SET LOCAL ROLE lifecontext_user;
  PERFORM pg_catalog.set_config('lifecontext.user_id', v_alice_uid::text, true);
  SELECT context.assert_upload_publishable(v_file_id, v_ext_uri) INTO v_res;
  IF v_res IS DISTINCT FROM TRUE THEN
    RAISE EXCEPTION 'FAIL: assert_upload_publishable returned % for owner at object_committed (user)', v_res;
  END IF;

  -- 5c. Different user (u_bob) -> FALSE
  PERFORM pg_catalog.set_config('lifecontext.user_id', v_bob_uid::text, true);
  SELECT context.assert_upload_publishable(v_file_id, v_ext_uri) INTO v_res;
  IF v_res IS DISTINCT FROM FALSE THEN
    RAISE EXCEPTION 'FAIL: assert_upload_publishable returned % for another user', v_res;
  END IF;

  -- 5d. Empty GUC and invalid GUC -> FALSE
  PERFORM pg_catalog.set_config('lifecontext.user_id', '', true);
  SELECT context.assert_upload_publishable(v_file_id, v_ext_uri) INTO v_res;
  IF v_res IS DISTINCT FROM FALSE THEN
    RAISE EXCEPTION 'FAIL: assert_upload_publishable returned % on empty GUC', v_res;
  END IF;
  PERFORM pg_catalog.set_config('lifecontext.user_id', 'not-a-uuid', true);
  SELECT context.assert_upload_publishable(v_file_id, v_ext_uri) INTO v_res;
  IF v_res IS DISTINCT FROM FALSE THEN
    RAISE EXCEPTION 'FAIL: assert_upload_publishable returned % on invalid GUC', v_res;
  END IF;

  -- 6. Publish vault.files row and verify mcp.check_file_published (active AND soft-archived)
  SET LOCAL ROLE lifecontext_mcp;
  SELECT mcp.check_file_published(v_file_id, v_ext_uri) INTO v_res;
  IF v_res IS DISTINCT FROM FALSE THEN
    RAISE EXCEPTION 'FAIL: mcp.check_file_published returned % before vault.files INSERT', v_res;
  END IF;

  SET LOCAL ROLE lifecontext_vault;
  PERFORM pg_catalog.set_config('lifecontext.user_id', v_alice_uid::text, true);
  PERFORM pg_catalog.set_config('lifecontext.actor', 'claude-mcp', true);
  PERFORM pg_catalog.set_config('lifecontext.reason', 'publish multipart upload', true);

  INSERT INTO vault.files (
    id, item_id, filename, mime_type, external_uri, checksum, external_size_bytes
  ) VALUES (
    v_file_id, v_item_id, 'archive.pdf', 'application/pdf', v_ext_uri, v_sha256, 25000000
  );

  -- Check active row as lifecontext_mcp (no user GUC, bypassing user RLS)
  SET LOCAL ROLE lifecontext_mcp;
  SELECT mcp.check_file_published(v_file_id, v_ext_uri) INTO v_res;
  IF v_res IS DISTINCT FROM TRUE THEN
    RAISE EXCEPTION 'FAIL: mcp.check_file_published returned % for active vault.files row', v_res;
  END IF;
  SELECT mcp.check_file_published(v_file_id, 'store:wrong/v1/' || v_blob_id::text) INTO v_res;
  IF v_res IS DISTINCT FROM FALSE THEN
    RAISE EXCEPTION 'FAIL: mcp.check_file_published returned % for wrong external_uri', v_res;
  END IF;

  -- Soft-archive vault.files row and verify mcp.check_file_published STILL returns TRUE
  SET LOCAL ROLE lifecontext_vault;
  PERFORM pg_catalog.set_config('lifecontext.user_id', v_alice_uid::text, true);
  UPDATE vault.files SET archived_at = now() WHERE id = v_file_id;

  SET LOCAL ROLE lifecontext_mcp;
  SELECT mcp.check_file_published(v_file_id, v_ext_uri) INTO v_res;
  IF v_res IS DISTINCT FROM TRUE THEN
    RAISE EXCEPTION 'FAIL: mcp.check_file_published returned % for soft-archived vault.files row', v_res;
  END IF;

  -- 7. Reject encrypted_dek IS NOT NULL on published
  v_blocked := FALSE;
  BEGIN
    UPDATE mcp.blob_uploads
    SET status = 'published'
    WHERE id = v_upload_id;
  EXCEPTION WHEN check_violation THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: status = published with non-NULL encrypted_dek was not rejected';
  END IF;

  -- Valid transition to published clears encrypted_dek
  UPDATE mcp.blob_uploads
  SET status = 'published', encrypted_dek = NULL, updated_at = now()
  WHERE id = v_upload_id;

  -- Verify assert_upload_publishable returns FALSE after transition to published
  SET LOCAL ROLE lifecontext_vault;
  PERFORM pg_catalog.set_config('lifecontext.user_id', v_alice_uid::text, true);
  SELECT context.assert_upload_publishable(v_file_id, v_ext_uri) INTO v_res;
  IF v_res IS DISTINCT FROM FALSE THEN
    RAISE EXCEPTION 'FAIL: assert_upload_publishable returned % on status = published', v_res;
  END IF;

  -- 8. Verify abort_requested -> aborted lifecycle, encrypted_dek CHECK, cap_hash retry after aborted,
  --    structural math CHECKs, and ON DELETE CASCADE on mcp.blob_upload_parts
  SET LOCAL ROLE lifecontext_mcp;

  -- 8a. Reject wrong encrypted_dek length (71 bytes)
  v_blocked := FALSE;
  BEGIN
    INSERT INTO mcp.blob_uploads (
      user_id, actor, item_id,
      store_name, store_id, blob_id, s3_key,
      upload_mode, encryption_mode, chunks_per_part,
      gen_id, gen_commitment, encrypted_dek,
      filename, total_size_bytes, part_size_bytes, total_parts, expires_at
    ) VALUES (
      v_alice_uid, 'console-ui', v_item_id,
      'myb2', v_store_id, uuidv7(), 'prod/blobs/00/02/baddek',
      'proxied', 'encrypted', 16,
      1, v_commitment, v_dek_71,
      'baddek.bin', 1000, 16777216, 1, now() + interval '24 hours'
    );
  EXCEPTION WHEN check_violation THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: 71-byte encrypted_dek was not rejected';
  END IF;

  -- 8b. Reject bad structural math (part_size_bytes / total_parts mismatch)
  v_blocked := FALSE;
  BEGIN
    INSERT INTO mcp.blob_uploads (
      user_id, actor, item_id,
      store_name, store_id, blob_id, s3_key,
      upload_mode, encryption_mode, chunks_per_part,
      gen_id, gen_commitment, encrypted_dek,
      filename, total_size_bytes, part_size_bytes, total_parts, expires_at
    ) VALUES (
      v_alice_uid, 'console-ui', v_item_id,
      'myb2', v_store_id, uuidv7(), 'prod/blobs/00/03/badmath',
      'proxied', 'encrypted', 16,
      1, v_commitment, v_dek_72,
      'badmath.bin', 25000000, 16777216, 1, now() + interval '24 hours'
    );
  EXCEPTION WHEN check_violation THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: mismatched total_parts was not rejected';
  END IF;

  -- 8c. Create a session with a fresh capability_token_hash, abort it, and verify retry succeeds
  INSERT INTO mcp.blob_uploads (
    user_id, actor, item_id, capability_token_hash,
    store_name, store_id, blob_id, s3_key,
    upload_mode, encryption_mode, chunks_per_part,
    gen_id, gen_commitment, encrypted_dek,
    filename, total_size_bytes, part_size_bytes, total_parts, expires_at
  ) VALUES (
    v_alice_uid, 'claude-mcp', v_item_id, decode(repeat('dd', 32), 'hex'),
    'myb2', v_store_id, v_abort_bid, 'prod/blobs/00/04/' || v_abort_bid::text,
    'proxied', 'encrypted', 16,
    1, v_commitment, v_dek_72,
    'aborted.bin', 25000000, 16777216, 2, now() + interval '24 hours'
  ) RETURNING id, file_id INTO v_abort_id, v_abort_fid;

  UPDATE mcp.blob_uploads
  SET status = 'open', s3_upload_id = 'mpu-abort-1', updated_at = now()
  WHERE id = v_abort_id;

  INSERT INTO mcp.blob_upload_parts (upload_id, part_number, etag, plaintext_bytes, ciphertext_bytes)
  VALUES (v_abort_id, 1, '"etag-abort-p1"', 16777216, 16777856);

  UPDATE mcp.blob_uploads
  SET status = 'abort_requested', updated_at = now()
  WHERE id = v_abort_id;

  -- Verify assert_upload_publishable returns FALSE on abort_requested
  SET LOCAL ROLE lifecontext_vault;
  PERFORM pg_catalog.set_config('lifecontext.user_id', v_alice_uid::text, true);
  SELECT context.assert_upload_publishable(v_abort_fid, v_abort_uri) INTO v_res;
  IF v_res IS DISTINCT FROM FALSE THEN
    RAISE EXCEPTION 'FAIL: assert_upload_publishable returned % on status = abort_requested', v_res;
  END IF;

  -- Reject encrypted_dek IS NOT NULL on aborted
  SET LOCAL ROLE lifecontext_mcp;
  v_blocked := FALSE;
  BEGIN
    UPDATE mcp.blob_uploads
    SET status = 'aborted'
    WHERE id = v_abort_id;
  EXCEPTION WHEN check_violation THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: status = aborted with non-NULL encrypted_dek was not rejected';
  END IF;

  -- Valid transition to aborted clears encrypted_dek
  UPDATE mcp.blob_uploads
  SET status = 'aborted', encrypted_dek = NULL, updated_at = now()
  WHERE id = v_abort_id;

  -- Verify assert_upload_publishable returns FALSE on aborted
  SET LOCAL ROLE lifecontext_vault;
  PERFORM pg_catalog.set_config('lifecontext.user_id', v_alice_uid::text, true);
  SELECT context.assert_upload_publishable(v_abort_fid, v_abort_uri) INTO v_res;
  IF v_res IS DISTINCT FROM FALSE THEN
    RAISE EXCEPTION 'FAIL: assert_upload_publishable returned % on status = aborted', v_res;
  END IF;

  -- Retry with the SAME capability_token_hash succeeds now that prior session is 'aborted'
  SET LOCAL ROLE lifecontext_mcp;
  INSERT INTO mcp.blob_uploads (
    user_id, actor, item_id, capability_token_hash,
    store_name, store_id, blob_id, s3_key,
    upload_mode, encryption_mode, chunks_per_part,
    gen_id, gen_commitment, encrypted_dek,
    filename, total_size_bytes, part_size_bytes, total_parts, expires_at
  ) VALUES (
    v_alice_uid, 'claude-mcp', v_item_id, decode(repeat('dd', 32), 'hex'),
    'myb2', v_store_id, uuidv7(), 'prod/blobs/00/05/retry',
    'proxied', 'encrypted', 16,
    1, v_commitment, v_dek_72,
    'retry.bin', 1000, 16777216, 1, now() + interval '24 hours'
  ) RETURNING id INTO v_retry_id;

  IF v_retry_id IS NULL THEN
    RAISE EXCEPTION 'FAIL: retry insert after aborted session failed';
  END IF;

  -- Verify ON DELETE CASCADE removes child mcp.blob_upload_parts rows
  DELETE FROM mcp.blob_uploads WHERE id = v_abort_id;
  SELECT count(*) INTO v_cnt FROM mcp.blob_upload_parts WHERE upload_id = v_abort_id;
  IF v_cnt <> 0 THEN
    RAISE EXCEPTION 'FAIL: ON DELETE CASCADE left % orphan rows in mcp.blob_upload_parts', v_cnt;
  END IF;

  RAISE NOTICE 'PASS: Test Suite 09 (RFC 0006 Phase 2 mcp.blob_uploads & RPCs)';
END $$;

ROLLBACK;

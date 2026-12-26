-- Versioning, Google Docs Restore, Diff-Only Audit, Redaction & Vault Hygiene

BEGIN;

INSERT INTO context.users (username) VALUES ('v_alice'), ('v_bob');

INSERT INTO context.circles (name, created_by) VALUES ('v_family', context.resolve_user_id('v_alice'));
INSERT INTO context.circle_members (circle, user_id, role, invited_by)
VALUES ('v_family', context.resolve_user_id('v_bob'), 'write', context.resolve_user_id('v_alice'));

DO $$
DECLARE
  v_alice_uid     UUID := context.resolve_user_id('v_alice');
  v_bob_uid       UUID := context.resolve_user_id('v_bob');
  v_id            UUID;
  v_file_id       UUID;
  v_ver           INTEGER;
  v_created_at    TIMESTAMPTZ;
  v_updated_at_1  TIMESTAMPTZ;
  v_updated_at_2  TIMESTAMPTZ;
  v_cnt           INTEGER;
  v_audit_before  INTEGER;
  v_audit_after   INTEGER;
  v_sha           TEXT;
  v_mime          TEXT;
  v_blocked       BOOLEAN;
  v_leaked        BOOLEAN;
BEGIN
  SET LOCAL ROLE myctx_vault;
  PERFORM pg_catalog.set_config('myctx.user_id', v_alice_uid::text, true);
  PERFORM pg_catalog.set_config('myctx.scopes', 'console:full', true);
  PERFORM pg_catalog.set_config('myctx.actor', 'ci-test-agent', true);
  PERFORM pg_catalog.set_config('myctx.reason', 'initial draft', true);

  -- v1 insert with unnormalized tags + TIMESTAMPTZ starts_on/ends_on
  INSERT INTO context.documents (space, title, body, tags, starts_on, ends_on)
  VALUES (
    'v_alice', '  Trip Plan  ', 'Line 1: Flights',
    ARRAY['Travel', ' italy ', 'travel', ''],
    '2026-07-01 09:00:00+00', '2026-07-14 18:00:00+00'
  )
  RETURNING id, version, created_at, updated_at INTO v_id, v_ver, v_created_at, v_updated_at_1;

  IF v_ver <> 1 THEN RAISE EXCEPTION 'FAIL: expected v1, got %', v_ver; END IF;

  -- Confirm normalization (trimmed title, lowercase deduped sorted tags)
  SELECT count(*) INTO v_cnt FROM context.documents
  WHERE id = v_id AND title = 'Trip Plan' AND tags = ARRAY['italy', 'travel'];
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: normalization did not clean title/tags'; END IF;

  -- No-op UPDATE (reordered tags, identical values) must NOT bump version or write audit row
  SELECT count(*) INTO v_audit_before FROM context.audit_log WHERE document_id = v_id;
  UPDATE context.documents SET tags = ARRAY['ITALY', 'travel'] WHERE id = v_id RETURNING version INTO v_ver;
  SELECT count(*) INTO v_audit_after FROM context.audit_log WHERE document_id = v_id;
  IF v_ver <> 1 OR v_audit_after <> v_audit_before THEN
    RAISE EXCEPTION 'FAIL: no-op update bumped version (%) or wrote audit row', v_ver;
  END IF;

  -- v2 meaningful edit (body only) + optimistic locking check
  UPDATE context.documents SET body = 'Should not apply' WHERE id = v_id AND version = 999;
  GET DIAGNOSTICS v_cnt = ROW_COUNT;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: optimistic lock matched stale version'; END IF;

  PERFORM pg_catalog.set_config('myctx.reason', 'added hotels', true);
  UPDATE context.documents
  SET body = E'Line 1: Flights\nLine 2: Hotels',
      created_by = NULL,
      created_at = '2000-01-01+00'
  WHERE id = v_id AND version = 1
  RETURNING version, updated_at INTO v_ver, v_updated_at_2;

  IF v_ver <> 2 THEN RAISE EXCEPTION 'FAIL: expected v2, got %', v_ver; END IF;

  -- Verify created_by/created_at are immutable
  SELECT count(*) INTO v_cnt FROM context.documents
  WHERE id = v_id AND context.person_name(created_by) = 'v_alice' AND created_at = v_created_at;
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: created_by or created_at was mutated'; END IF;

  -- v3 tag-only edit: old_data must be diff-only (no body), document_versions v3 must have full body
  UPDATE context.documents SET tags = ARRAY['italy', 'travel', '2026'] WHERE id = v_id
  RETURNING version INTO v_ver;
  IF v_ver <> 3 THEN RAISE EXCEPTION 'FAIL: expected v3, got %', v_ver; END IF;

  SELECT count(*) INTO v_cnt FROM context.audit_log
  WHERE document_id = v_id AND document_version = 3 AND NOT (old_data ? 'body') AND (new_data->>'body') = E'Line 1: Flights\nLine 2: Hotels';
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: v3 audit row should have diff-only old_data and full new_data'; END IF;

  -- v4 archive, then v5 non-destructive Google Docs restore of v1 via plain UPDATE ... FROM document_versions
  -- The timestamp deliberately contains a test PIN. It is safe to log this metadata.
  UPDATE context.documents SET archived_at = '2026-07-15 12:00:00.199881+00' WHERE id = v_id RETURNING version INTO v_ver;
  IF v_ver <> 4 THEN RAISE EXCEPTION 'FAIL: expected v4 on archive, got %', v_ver; END IF;
  IF EXISTS (SELECT FROM context.active_documents WHERE id = v_id) THEN
    RAISE EXCEPTION 'FAIL: archived document still in active_documents';
  END IF;

  PERFORM pg_catalog.set_config('myctx.reason', 'restore v1', true);
  UPDATE context.documents i
  SET title = v.title, body = v.body, tags = v.tags,
      starts_on = v.starts_on, ends_on = v.ends_on, archived_at = NULL
  FROM context.document_versions v
  WHERE i.id = v_id AND v.document_id = i.id AND v.version = 1
  RETURNING i.version INTO v_ver;
  IF v_ver <> 5 THEN RAISE EXCEPTION 'FAIL: expected v5 after restore, got %', v_ver; END IF;

  SELECT count(*) INTO v_cnt FROM context.active_documents
  WHERE id = v_id AND body = 'Line 1: Flights' AND tags = ARRAY['italy', 'travel'];
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: restore did not un-archive and recover v1 state'; END IF;

  -- Verify all 5 versions exist in context.document_versions
  SELECT count(*) INTO v_cnt FROM context.document_versions WHERE document_id = v_id;
  IF v_cnt <> 5 THEN RAISE EXCEPTION 'FAIL: expected 5 rows in document_versions, got %', v_cnt; END IF;

  -- Tamper-proof audit_log: INSERT, UPDATE, DELETE all rejected
  v_blocked := FALSE;
  BEGIN
    INSERT INTO context.audit_log (table_name, action, document_id, space, changed_by)
    VALUES ('context.documents', 'INSERT', v_id, 'v_alice', NULL);
  EXCEPTION WHEN insufficient_privilege THEN v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: direct INSERT into audit_log allowed'; END IF;

  v_blocked := FALSE;
  BEGIN
    UPDATE context.audit_log SET change_reason = 'tampered' WHERE document_id = v_id;
  EXCEPTION WHEN insufficient_privilege THEN v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: direct UPDATE on audit_log allowed'; END IF;

  v_blocked := FALSE;
  BEGIN
    DELETE FROM context.audit_log WHERE document_id = v_id;
  EXCEPTION WHEN insufficient_privilege THEN v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: direct DELETE on audit_log allowed'; END IF;

  -- Vault secrets versioning & audit hygiene (no secret values logged in audit_log; full snapshots in vault.secret_versions)
  PERFORM pg_catalog.set_config('myctx.reason', 'initial secret', true);
  INSERT INTO vault.secrets (document_id, data)
  VALUES (v_id, '{"ssn":"v1:0000000000000000:123-45-6789","pin":"v1:0000000000000000:9988"}'::jsonb)
  RETURNING version INTO v_ver;
  IF v_ver <> 1 THEN RAISE EXCEPTION 'FAIL: expected vault.secrets v1, got %', v_ver; END IF;

  PERFORM pg_catalog.set_config('myctx.reason', 'rotate pin', true);
  UPDATE vault.secrets
  SET data = '{"ssn":"v1:0000000000000000:123-45-6789","pin":"v1:0000000000000000:4455"}'::jsonb
  WHERE document_id = v_id
  RETURNING version INTO v_ver;
  IF v_ver <> 2 THEN RAISE EXCEPTION 'FAIL: expected vault.secrets v2, got %', v_ver; END IF;

  -- No-op UPDATE on vault.secrets must NOT bump version or write audit/secret_versions rows
  SELECT count(*) INTO v_audit_before FROM context.audit_log WHERE document_id = v_id AND table_name = 'vault.secrets';
  UPDATE vault.secrets
  SET data = '{"pin":"v1:0000000000000000:4455","ssn":"v1:0000000000000000:123-45-6789"}'::jsonb
  WHERE document_id = v_id
  RETURNING version INTO v_ver;
  SELECT count(*) INTO v_audit_after FROM context.audit_log WHERE document_id = v_id AND table_name = 'vault.secrets';
  IF v_ver <> 2 OR v_audit_before <> 2 OR v_audit_after <> v_audit_before THEN
    RAISE EXCEPTION 'FAIL: vault.secrets no-op bumped version (%) or wrote audit row', v_ver;
  END IF;

  -- Verify vault.secret_versions contains v1 & v2 snapshots with exact metadata
  SELECT count(*) INTO v_cnt FROM vault.secret_versions WHERE document_id = v_id;
  IF v_cnt <> 2 THEN RAISE EXCEPTION 'FAIL: expected 2 rows in vault.secret_versions, got %', v_cnt; END IF;

  SELECT count(*) INTO v_cnt FROM vault.secret_versions
  WHERE document_id = v_id AND version = 1 AND data->>'pin' = 'v1:0000000000000000:9988' AND space = 'v_alice';
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: vault.secret_versions v1 snapshot mismatch'; END IF;

  SELECT count(*) INTO v_cnt FROM vault.secret_versions
  WHERE document_id = v_id AND version = 2 AND data->>'pin' = 'v1:0000000000000000:4455'
    AND changed_fields = ARRAY['pin'] AND actor_app = 'ci-test-agent' AND change_reason = 'rotate pin';
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: vault.secret_versions v2 snapshot mismatch'; END IF;

  -- Tamper-proof vault.secret_versions: INSERT, UPDATE, DELETE all rejected (42501)
  v_blocked := FALSE;
  BEGIN
    INSERT INTO vault.secret_versions (document_id, version, space, data, changed_by)
    VALUES (v_id, 99, 'v_alice', '{"fake":"v1:0000000000000000:1"}'::jsonb, NULL);
  EXCEPTION WHEN insufficient_privilege THEN v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: direct INSERT into vault.secret_versions allowed'; END IF;

  v_blocked := FALSE;
  BEGIN
    UPDATE vault.secret_versions SET change_reason = 'tampered' WHERE document_id = v_id;
  EXCEPTION WHEN insufficient_privilege THEN v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: direct UPDATE on vault.secret_versions allowed'; END IF;

  v_blocked := FALSE;
  BEGIN
    DELETE FROM vault.secret_versions WHERE document_id = v_id;
  EXCEPTION WHEN insufficient_privilege THEN v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: direct DELETE on vault.secret_versions allowed'; END IF;

  -- Secret writes must log only key names, including the previous snapshot on rotation.
  SELECT count(*) INTO v_cnt FROM context.audit_log
  WHERE document_id = v_id AND table_name = 'vault.secrets' AND action = 'INSERT'
    AND changed_fields = ARRAY['pin', 'ssn'] AND old_data IS NULL
    AND new_data = '{"keys":["pin","ssn"]}'::jsonb;
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: expected a keys-only vault.secrets INSERT audit row'; END IF;

  SELECT count(*) INTO v_cnt FROM context.audit_log
  WHERE document_id = v_id AND table_name = 'vault.secrets' AND action = 'UPDATE'
    AND changed_fields = ARRAY['pin'] AND old_data = '{"keys":["pin","ssn"]}'::jsonb
    AND new_data = '{"keys":["pin","ssn"]}'::jsonb;
  IF v_cnt <> 1 THEN
    RAISE EXCEPTION 'FAIL: expected a keys-only vault.secrets UPDATE audit row for pin';
  END IF;

  -- Secret read auditing via vault.log_secret_read() (key names only, zero secret values, space enforced)
  PERFORM pg_catalog.set_config('myctx.reason', 'populate tax form', true);
  PERFORM vault.log_secret_read(v_id, 2, 'v_alice', ARRAY['ssn', 'pin']);

  SELECT count(*) INTO v_cnt FROM context.audit_log
  WHERE document_id = v_id AND table_name = 'vault.secrets' AND action = 'READ'
    AND document_version = 2 AND space = 'v_alice' AND context.person_name(changed_by) = 'v_alice'
    AND actor_app = 'ci-test-agent' AND change_reason = 'populate tax form'
    AND changed_fields = ARRAY['pin', 'ssn'] AND old_data IS NULL
    AND new_data = '{"keys":["pin","ssn"]}'::jsonb;
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: vault.log_secret_read did not record expected READ audit row'; END IF;

  -- Non-member calling vault.log_secret_read for another user's space fails with 42501
  v_blocked := FALSE;
  BEGIN
    PERFORM vault.log_secret_read(v_id, 2, 'v_bob', ARRAY['pin']);
  EXCEPTION WHEN insufficient_privilege THEN v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: vault.log_secret_read allowed logging for unauthorized space'; END IF;

  -- Vault files: explicit mime_type normalization + auto-sha256 checksum
  INSERT INTO vault.files (document_id, filename, description, mime_type, data)
  VALUES (v_id, 'scan.pdf', 'Front', ' Application/PDF ', convert_to('SUPER_BINARY_PAYLOAD', 'UTF8'))
  RETURNING mime_type, checksum INTO v_mime, v_sha;
  IF v_mime <> 'application/pdf' THEN
    RAISE EXCEPTION 'FAIL: vault.files mime_type not normalized (got %)', v_mime;
  END IF;
  IF v_sha IS DISTINCT FROM encode(sha256(convert_to('SUPER_BINARY_PAYLOAD', 'UTF8')), 'hex') THEN
    RAISE EXCEPTION 'FAIL: vault.files checksum sha256 mismatch';
  END IF;

  -- Magic-byte auto-detection when mime_type is omitted (JPEG & PDF)
  INSERT INTO vault.files (document_id, filename, description, data)
  VALUES (v_id, 'visa-photo.jpg', 'US Visa photo', decode('ffd8ffe000104a464946', 'hex'))
  RETURNING mime_type INTO v_mime;
  IF v_mime <> 'image/jpeg' THEN
    RAISE EXCEPTION 'FAIL: expected auto-detected image/jpeg, got %', v_mime;
  END IF;

  INSERT INTO vault.files (document_id, filename, data)
  VALUES (v_id, 'passport', convert_to('%PDF-1.4', 'UTF8'))
  RETURNING id INTO v_file_id;
  IF NOT EXISTS (
    SELECT FROM vault.active_files WHERE id = v_file_id AND mime_type = 'application/pdf' AND has_data
  ) THEN
    RAISE EXCEPTION 'FAIL: vault.active_files missing auto-detected PDF';
  END IF;

  -- Invalid mime_type rejected
  v_blocked := FALSE;
  BEGIN
    INSERT INTO vault.files (document_id, filename, mime_type, external_uri)
    VALUES (v_id, 'bad.jpg', 'JPG', 'immich:asset/0195a800-0000-7000-8000-000000000001');
  EXCEPTION WHEN check_violation THEN v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: invalid mime_type JPG was allowed'; END IF;

  -- Row with neither data nor external_uri rejected
  v_blocked := FALSE;
  BEGIN
    INSERT INTO vault.files (document_id, filename, mime_type)
    VALUES (v_id, 'empty.pdf', 'application/pdf');
  EXCEPTION WHEN check_violation THEN v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: vault.files row without data or external_uri allowed'; END IF;

  -- External-only Paperless reference (no inline bytes, caller checksum preserved)
  INSERT INTO vault.files (document_id, filename, description, mime_type, external_uri, checksum)
  VALUES (v_id, 'passport-paperless.pdf', 'Paperless scan', 'application/pdf', 'paperless:doc/142', 'D41D8CD98F00B204E9800998ECF8427E')
  RETURNING checksum INTO v_sha;
  IF v_sha <> 'd41d8cd98f00b204e9800998ecf8427e' THEN
    RAISE EXCEPTION 'FAIL: external ref checksum not normalized (got %)', v_sha;
  END IF;

  -- Duplicate active (document_id, external_uri) rejected
  v_blocked := FALSE;
  BEGIN
    INSERT INTO vault.files (document_id, filename, mime_type, external_uri)
    VALUES (v_id, 'dup.pdf', 'application/pdf', 'paperless:doc/142');
  EXCEPTION WHEN unique_violation THEN v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: duplicate (document_id, external_uri) was allowed'; END IF;

  -- vault.active_files exposes inline + external rows with has_data flag
  SELECT count(*) INTO v_cnt FROM vault.active_files WHERE document_id = v_id AND has_data = TRUE;
  IF v_cnt <> 3 THEN RAISE EXCEPTION 'FAIL: expected 3 inline files in vault.active_files, got %', v_cnt; END IF;
  SELECT count(*) INTO v_cnt FROM vault.active_files WHERE document_id = v_id AND has_data = FALSE AND external_uri = 'paperless:doc/142';
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: expected 1 external ref in vault.active_files, got %', v_cnt; END IF;

  SELECT EXISTS (
    SELECT 1 FROM context.audit_log
    WHERE document_id = v_id AND table_name = 'vault.files'
      AND (old_data::text LIKE '%SUPER_BINARY_PAYLOAD%' OR new_data::text LIKE '%SUPER_BINARY_PAYLOAD%')
  ) INTO v_leaked;
  IF v_leaked THEN RAISE EXCEPTION 'FAIL: vault.files binary data leaked into audit_log'; END IF;

  -- Space transitions: v_alice -> v_family redacts old_data dynamically for ANY circle;
  -- v_family -> v_alice revokes v_bob's access (zero post-unshare leak!)
  UPDATE context.documents SET space = 'v_family' WHERE id = v_id;

  PERFORM pg_catalog.set_config('myctx.user_id', v_bob_uid::text, true);

  SELECT count(*) INTO v_cnt FROM context.audit_log
  WHERE document_id = v_id AND (old_data->>'redacted')::boolean = TRUE;
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: personal->v_family promotion did not redact old_data'; END IF;

  -- Bob should only see version 6 in document_versions (never v1..v5 from alice's personal space)
  SELECT count(*) INTO v_cnt FROM context.document_versions WHERE document_id = v_id;
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: bob saw pre-share versions in document_versions (got %)', v_cnt; END IF;

  -- Bob must NOT see pre-share secret versions (v1..v2 written in v_alice), even though he can read current vault.secrets
  SELECT count(*) INTO v_cnt FROM vault.secret_versions WHERE document_id = v_id;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: bob saw pre-share secret_versions from v_alice (got %)', v_cnt; END IF;

  SELECT count(*) INTO v_cnt FROM vault.secrets WHERE document_id = v_id AND version = 2;
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: bob could not read current v_family vault.secrets row'; END IF;

  -- Alice updates the secret while in v_family -> creates v3; bob sees ONLY v3
  PERFORM pg_catalog.set_config('myctx.user_id', v_alice_uid::text, true);
  PERFORM pg_catalog.set_config('myctx.reason', 'shared pin update', true);
  UPDATE vault.secrets SET data = '{"ssn":"v1:0000000000000000:123-45-6789","pin":"v1:0000000000000000:7788"}'::jsonb WHERE document_id = v_id
  RETURNING version INTO v_ver;
  IF v_ver <> 3 THEN RAISE EXCEPTION 'FAIL: expected vault.secrets v3, got %', v_ver; END IF;

  PERFORM pg_catalog.set_config('myctx.user_id', v_bob_uid::text, true);
  SELECT count(*) INTO v_cnt FROM vault.secret_versions WHERE document_id = v_id;
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: bob should see only v3 in vault.secret_versions, got %', v_cnt; END IF;
  SELECT count(*) INTO v_cnt FROM vault.secret_versions WHERE document_id = v_id AND version = 3 AND data->>'pin' = 'v1:0000000000000000:7788';
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: bob did not see v3 snapshot in vault.secret_versions'; END IF;

  -- Alice moves it back to v_alice: detaches v_family, redacts new_data in audit_log, AND immediately revokes bob's access!
  PERFORM pg_catalog.set_config('myctx.user_id', v_alice_uid::text, true);
  UPDATE context.documents SET space = 'v_alice', body = 'Now private again' WHERE id = v_id;

  SELECT count(*) INTO v_cnt FROM context.audit_log
  WHERE document_id = v_id AND (new_data->>'redacted')::boolean = TRUE AND new_data::text NOT LIKE '%Now private again%';
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: circle->personal transition did not redact new_data'; END IF;

  PERFORM pg_catalog.set_config('myctx.user_id', v_bob_uid::text, true);
  SELECT count(*) INTO v_cnt FROM context.documents WHERE id = v_id;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: bob still saw document after move back to v_alice'; END IF;

  SELECT count(*) INTO v_cnt FROM context.document_versions WHERE document_id = v_id;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: bob still saw document_versions after move back to v_alice'; END IF;

  SELECT count(*) INTO v_cnt FROM vault.secret_versions WHERE document_id = v_id;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: bob still saw vault.secret_versions after move back to v_alice'; END IF;

END $$;

ROLLBACK;

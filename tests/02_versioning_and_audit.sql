-- SQL Test Suite 02: Versioning, Google Docs Restore, Diff-Only Audit, Redaction & Vault Hygiene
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
  ('v_alice', 'Alice', TRUE),
  ('v_bob',   'Bob',   TRUE);

INSERT INTO context.circles (name, description, auto_co_own, created_by)
VALUES ('v_family', 'Version test shared circle', FALSE, 'v_alice')
ON CONFLICT (name) DO NOTHING;

INSERT INTO context.circle_members (circle, user_id, role, invited_by)
VALUES
  ('v_family', context.resolve_user_id('v_alice'), 'owner', 'v_alice'),
  ('v_family', context.resolve_user_id('v_bob'),   'write', 'v_alice')
ON CONFLICT (circle, user_id) DO NOTHING;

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
  SET LOCAL ROLE lifecontext_vault;
  PERFORM pg_catalog.set_config('lifecontext.user_id', v_alice_uid::text, true);
  PERFORM pg_catalog.set_config('lifecontext.scopes', 'console:full', true);
  PERFORM pg_catalog.set_config('lifecontext.actor', 'ci-test-agent', true);
  PERFORM pg_catalog.set_config('lifecontext.reason', 'initial draft', true);

  -- v1 insert with unnormalized tags + TIMESTAMPTZ starts_on/ends_on
  INSERT INTO context.items (space, title, body, tags, starts_on, ends_on)
  VALUES (
    'v_alice', '  Trip Plan  ', 'Line 1: Flights',
    ARRAY['Travel', ' italy ', 'travel', ''],
    '2026-07-01 09:00:00+00', '2026-07-14 18:00:00+00'
  )
  RETURNING id, version, created_at, updated_at INTO v_id, v_ver, v_created_at, v_updated_at_1;

  IF v_ver <> 1 THEN RAISE EXCEPTION 'FAIL: expected v1, got %', v_ver; END IF;

  -- Confirm normalization (trimmed title, lowercase deduped sorted tags)
  SELECT count(*) INTO v_cnt FROM context.items
  WHERE id = v_id AND title = 'Trip Plan' AND tags = ARRAY['italy', 'travel'];
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: normalization did not clean title/tags'; END IF;

  -- No-op UPDATE (reordered tags, identical values) must NOT bump version or write audit row
  SELECT count(*) INTO v_audit_before FROM context.audit_log WHERE item_id = v_id;
  UPDATE context.items SET tags = ARRAY['ITALY', 'travel'] WHERE id = v_id RETURNING version INTO v_ver;
  SELECT count(*) INTO v_audit_after FROM context.audit_log WHERE item_id = v_id;
  IF v_ver <> 1 OR v_audit_after <> v_audit_before THEN
    RAISE EXCEPTION 'FAIL: no-op update bumped version (%) or wrote audit row', v_ver;
  END IF;

  -- v2 meaningful edit (body only) + optimistic locking check
  UPDATE context.items SET body = 'Should not apply' WHERE id = v_id AND version = 999;
  GET DIAGNOSTICS v_cnt = ROW_COUNT;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: optimistic lock matched stale version'; END IF;

  PERFORM pg_catalog.set_config('lifecontext.reason', 'added hotels', true);
  UPDATE context.items
  SET body = E'Line 1: Flights\nLine 2: Hotels',
      created_by = 'spoofed',
      created_at = '2000-01-01+00'
  WHERE id = v_id AND version = 1
  RETURNING version, updated_at INTO v_ver, v_updated_at_2;

  IF v_ver <> 2 THEN RAISE EXCEPTION 'FAIL: expected v2, got %', v_ver; END IF;

  -- Verify created_by/created_at are immutable
  SELECT count(*) INTO v_cnt FROM context.items
  WHERE id = v_id AND created_by = 'v_alice' AND created_at = v_created_at;
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: created_by or created_at was mutated'; END IF;

  -- v3 tag-only edit: old_data must be diff-only (no body), item_versions v3 must have full body
  UPDATE context.items SET tags = ARRAY['italy', 'travel', '2026'] WHERE id = v_id
  RETURNING version INTO v_ver;
  IF v_ver <> 3 THEN RAISE EXCEPTION 'FAIL: expected v3, got %', v_ver; END IF;

  SELECT count(*) INTO v_cnt FROM context.audit_log
  WHERE item_id = v_id AND item_version = 3 AND NOT (old_data ? 'body') AND (new_data->>'body') = E'Line 1: Flights\nLine 2: Hotels';
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: v3 audit row should have diff-only old_data and full new_data'; END IF;

  -- v4 archive, then v5 non-destructive Google Docs restore of v1 via plain UPDATE ... FROM item_versions
  UPDATE context.items SET archived_at = now() WHERE id = v_id RETURNING version INTO v_ver;
  IF v_ver <> 4 THEN RAISE EXCEPTION 'FAIL: expected v4 on archive, got %', v_ver; END IF;

  PERFORM pg_catalog.set_config('lifecontext.reason', 'restore v1', true);
  UPDATE context.items i
  SET title = v.title, body = v.body, tags = v.tags,
      starts_on = v.starts_on, ends_on = v.ends_on, archived_at = NULL
  FROM context.item_versions v
  WHERE i.id = v_id AND v.item_id = i.id AND v.version = 1
  RETURNING i.version INTO v_ver;
  IF v_ver <> 5 THEN RAISE EXCEPTION 'FAIL: expected v5 after restore, got %', v_ver; END IF;

  SELECT count(*) INTO v_cnt FROM context.active_items
  WHERE id = v_id AND body = 'Line 1: Flights' AND tags = ARRAY['italy', 'travel'];
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: restore did not un-archive and recover v1 state'; END IF;

  -- Verify all 5 versions exist in context.item_versions
  SELECT count(*) INTO v_cnt FROM context.item_versions WHERE item_id = v_id;
  IF v_cnt <> 5 THEN RAISE EXCEPTION 'FAIL: expected 5 rows in item_versions, got %', v_cnt; END IF;

  -- Tamper-proof audit_log: INSERT, UPDATE, DELETE all rejected
  v_blocked := FALSE;
  BEGIN
    INSERT INTO context.audit_log (table_name, action, item_id, space, changed_by)
    VALUES ('context.items', 'INSERT', v_id, 'v_alice', 'fake');
  EXCEPTION WHEN insufficient_privilege THEN v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: direct INSERT into audit_log allowed'; END IF;

  v_blocked := FALSE;
  BEGIN
    UPDATE context.audit_log SET change_reason = 'tampered' WHERE item_id = v_id;
  EXCEPTION WHEN insufficient_privilege THEN v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: direct UPDATE on audit_log allowed'; END IF;

  v_blocked := FALSE;
  BEGIN
    DELETE FROM context.audit_log WHERE item_id = v_id;
  EXCEPTION WHEN insufficient_privilege THEN v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: direct DELETE on audit_log allowed'; END IF;

  -- Vault secrets versioning & audit hygiene (no secret values logged in audit_log; full snapshots in vault.secret_versions)
  PERFORM pg_catalog.set_config('lifecontext.reason', 'initial secret', true);
  INSERT INTO vault.secrets (item_id, data)
  VALUES (v_id, '{"ssn":"123-45-6789","pin":"9988"}'::jsonb)
  RETURNING version INTO v_ver;
  IF v_ver <> 1 THEN RAISE EXCEPTION 'FAIL: expected vault.secrets v1, got %', v_ver; END IF;

  PERFORM pg_catalog.set_config('lifecontext.reason', 'rotate pin', true);
  UPDATE vault.secrets
  SET data = '{"ssn":"123-45-6789","pin":"4455"}'::jsonb
  WHERE item_id = v_id
  RETURNING version INTO v_ver;
  IF v_ver <> 2 THEN RAISE EXCEPTION 'FAIL: expected vault.secrets v2, got %', v_ver; END IF;

  -- No-op UPDATE on vault.secrets must NOT bump version or write audit/secret_versions rows
  SELECT count(*) INTO v_audit_before FROM context.audit_log WHERE item_id = v_id AND table_name = 'vault.secrets';
  UPDATE vault.secrets
  SET data = '{"pin":"4455","ssn":"123-45-6789"}'::jsonb
  WHERE item_id = v_id
  RETURNING version INTO v_ver;
  SELECT count(*) INTO v_audit_after FROM context.audit_log WHERE item_id = v_id AND table_name = 'vault.secrets';
  IF v_ver <> 2 OR v_audit_after <> v_audit_before THEN
    RAISE EXCEPTION 'FAIL: vault.secrets no-op bumped version (%) or wrote audit row', v_ver;
  END IF;

  -- Verify vault.secret_versions contains v1 & v2 snapshots with exact metadata
  SELECT count(*) INTO v_cnt FROM vault.secret_versions WHERE item_id = v_id;
  IF v_cnt <> 2 THEN RAISE EXCEPTION 'FAIL: expected 2 rows in vault.secret_versions, got %', v_cnt; END IF;

  SELECT count(*) INTO v_cnt FROM vault.secret_versions
  WHERE item_id = v_id AND version = 1 AND data->>'pin' = '9988' AND space = 'v_alice';
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: vault.secret_versions v1 snapshot mismatch'; END IF;

  SELECT count(*) INTO v_cnt FROM vault.secret_versions
  WHERE item_id = v_id AND version = 2 AND data->>'pin' = '4455'
    AND changed_fields = ARRAY['pin'] AND actor_app = 'ci-test-agent' AND change_reason = 'rotate pin';
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: vault.secret_versions v2 snapshot mismatch'; END IF;

  -- Tamper-proof vault.secret_versions: INSERT, UPDATE, DELETE all rejected (42501)
  v_blocked := FALSE;
  BEGIN
    INSERT INTO vault.secret_versions (item_id, version, space, data, changed_by)
    VALUES (v_id, 99, 'v_alice', '{"fake":"1"}'::jsonb, 'v_alice');
  EXCEPTION WHEN insufficient_privilege THEN v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: direct INSERT into vault.secret_versions allowed'; END IF;

  v_blocked := FALSE;
  BEGIN
    UPDATE vault.secret_versions SET change_reason = 'tampered' WHERE item_id = v_id;
  EXCEPTION WHEN insufficient_privilege THEN v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: direct UPDATE on vault.secret_versions allowed'; END IF;

  v_blocked := FALSE;
  BEGIN
    DELETE FROM vault.secret_versions WHERE item_id = v_id;
  EXCEPTION WHEN insufficient_privilege THEN v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: direct DELETE on vault.secret_versions allowed'; END IF;

  SELECT EXISTS (
    SELECT 1 FROM context.audit_log
    WHERE item_id = v_id
      AND (old_data::text ~ '123-45-6789|9988|4455' OR new_data::text ~ '123-45-6789|9988|4455')
  ) INTO v_leaked;
  IF v_leaked THEN RAISE EXCEPTION 'FAIL: raw secret value leaked into audit_log'; END IF;

  SELECT count(*) INTO v_cnt FROM context.audit_log
  WHERE item_id = v_id AND table_name = 'vault.secrets' AND action = 'UPDATE' AND changed_fields = ARRAY['pin'];
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: vault.secrets UPDATE did not log exact changed key [pin]'; END IF;

  -- Secret read auditing via vault.log_secret_read() (key names only, zero secret values, space enforced)
  PERFORM pg_catalog.set_config('lifecontext.reason', 'populate tax form', true);
  PERFORM vault.log_secret_read(v_id, 2, 'v_alice', ARRAY['ssn', 'pin']);

  SELECT count(*) INTO v_cnt FROM context.audit_log
  WHERE item_id = v_id AND table_name = 'vault.secrets' AND action = 'READ'
    AND item_version = 2 AND space = 'v_alice' AND changed_by = 'v_alice'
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
  INSERT INTO vault.files (item_id, filename, description, mime_type, data)
  VALUES (v_id, 'scan.pdf', 'Front', ' Application/PDF ', convert_to('SUPER_BINARY_PAYLOAD', 'UTF8'))
  RETURNING id, mime_type, checksum INTO v_file_id, v_mime, v_sha;
  IF v_mime <> 'application/pdf' THEN
    RAISE EXCEPTION 'FAIL: vault.files mime_type not normalized (got %)', v_mime;
  END IF;
  IF v_sha <> encode(sha256(convert_to('SUPER_BINARY_PAYLOAD', 'UTF8')), 'hex') THEN
    RAISE EXCEPTION 'FAIL: vault.files checksum sha256 mismatch';
  END IF;

  -- Magic-byte auto-detection when mime_type is omitted (JPEG & PDF)
  INSERT INTO vault.files (item_id, filename, description, data)
  VALUES (v_id, 'visa-photo.jpg', 'US Visa photo', decode('ffd8ffe000104a464946', 'hex'))
  RETURNING mime_type INTO v_mime;
  IF v_mime <> 'image/jpeg' THEN
    RAISE EXCEPTION 'FAIL: expected auto-detected image/jpeg, got %', v_mime;
  END IF;

  -- Invalid mime_type rejected
  v_blocked := FALSE;
  BEGIN
    INSERT INTO vault.files (item_id, filename, mime_type, external_uri)
    VALUES (v_id, 'bad.jpg', 'JPG', 'immich:asset/0195a800-0000-7000-8000-000000000001');
  EXCEPTION WHEN check_violation THEN v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: invalid mime_type JPG was allowed'; END IF;

  -- Row with neither data nor external_uri rejected
  v_blocked := FALSE;
  BEGIN
    INSERT INTO vault.files (item_id, filename, mime_type)
    VALUES (v_id, 'empty.pdf', 'application/pdf');
  EXCEPTION WHEN check_violation THEN v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: vault.files row without data or external_uri allowed'; END IF;

  -- External-only Paperless reference (no inline bytes, caller checksum preserved)
  INSERT INTO vault.files (item_id, filename, description, mime_type, external_uri, checksum)
  VALUES (v_id, 'passport-paperless.pdf', 'Paperless scan', 'application/pdf', 'paperless:doc/142', 'D41D8CD98F00B204E9800998ECF8427E')
  RETURNING checksum INTO v_sha;
  IF v_sha <> 'd41d8cd98f00b204e9800998ecf8427e' THEN
    RAISE EXCEPTION 'FAIL: external ref checksum not normalized (got %)', v_sha;
  END IF;

  -- Duplicate active (item_id, external_uri) rejected
  v_blocked := FALSE;
  BEGIN
    INSERT INTO vault.files (item_id, filename, mime_type, external_uri)
    VALUES (v_id, 'dup.pdf', 'application/pdf', 'paperless:doc/142');
  EXCEPTION WHEN unique_violation THEN v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: duplicate (item_id, external_uri) was allowed'; END IF;

  -- vault.active_files exposes inline + external rows with has_data flag
  SELECT count(*) INTO v_cnt FROM vault.active_files WHERE item_id = v_id AND has_data = TRUE;
  IF v_cnt <> 2 THEN RAISE EXCEPTION 'FAIL: expected 2 inline files in vault.active_files, got %', v_cnt; END IF;
  SELECT count(*) INTO v_cnt FROM vault.active_files WHERE item_id = v_id AND has_data = FALSE AND external_uri = 'paperless:doc/142';
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: expected 1 external ref in vault.active_files, got %', v_cnt; END IF;

  SELECT EXISTS (
    SELECT 1 FROM context.audit_log
    WHERE item_id = v_id AND table_name = 'vault.files'
      AND (old_data::text LIKE '%SUPER_BINARY_PAYLOAD%' OR new_data::text LIKE '%SUPER_BINARY_PAYLOAD%')
  ) INTO v_leaked;
  IF v_leaked THEN RAISE EXCEPTION 'FAIL: vault.files binary data leaked into audit_log'; END IF;

  -- Space transitions: v_alice -> v_family redacts old_data dynamically for ANY circle;
  -- v_family -> v_alice revokes v_bob's access (zero post-unshare leak!)
  UPDATE context.items SET space = 'v_family' WHERE id = v_id;

  PERFORM pg_catalog.set_config('lifecontext.user_id', v_bob_uid::text, true);

  SELECT count(*) INTO v_cnt FROM context.audit_log
  WHERE item_id = v_id AND (old_data->>'redacted')::boolean = TRUE;
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: personal->v_family promotion did not redact old_data'; END IF;

  -- Bob should only see version 6 in item_versions (never v1..v5 from alice's personal space)
  SELECT count(*) INTO v_cnt FROM context.item_versions WHERE item_id = v_id;
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: bob saw pre-share versions in item_versions (got %)', v_cnt; END IF;

  -- Bob must NOT see pre-share secret versions (v1..v2 written in v_alice), even though he can read current vault.secrets
  SELECT count(*) INTO v_cnt FROM vault.secret_versions WHERE item_id = v_id;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: bob saw pre-share secret_versions from v_alice (got %)', v_cnt; END IF;

  SELECT count(*) INTO v_cnt FROM vault.secrets WHERE item_id = v_id AND version = 2;
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: bob could not read current v_family vault.secrets row'; END IF;

  -- Alice updates the secret while in v_family -> creates v3; bob sees ONLY v3
  PERFORM pg_catalog.set_config('lifecontext.user_id', v_alice_uid::text, true);
  PERFORM pg_catalog.set_config('lifecontext.reason', 'shared pin update', true);
  UPDATE vault.secrets SET data = '{"ssn":"123-45-6789","pin":"7788"}'::jsonb WHERE item_id = v_id
  RETURNING version INTO v_ver;
  IF v_ver <> 3 THEN RAISE EXCEPTION 'FAIL: expected vault.secrets v3, got %', v_ver; END IF;

  PERFORM pg_catalog.set_config('lifecontext.user_id', v_bob_uid::text, true);
  SELECT count(*) INTO v_cnt FROM vault.secret_versions WHERE item_id = v_id;
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: bob should see only v3 in vault.secret_versions, got %', v_cnt; END IF;
  SELECT count(*) INTO v_cnt FROM vault.secret_versions WHERE item_id = v_id AND version = 3 AND data->>'pin' = '7788';
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: bob did not see v3 snapshot in vault.secret_versions'; END IF;

  -- Alice moves it back to v_alice: detaches v_family, redacts new_data in audit_log, AND immediately revokes bob's access!
  PERFORM pg_catalog.set_config('lifecontext.user_id', v_alice_uid::text, true);
  UPDATE context.items SET space = 'v_alice', body = 'Now private again' WHERE id = v_id;

  SELECT count(*) INTO v_cnt FROM context.audit_log
  WHERE item_id = v_id AND (new_data->>'redacted')::boolean = TRUE AND new_data::text NOT LIKE '%Now private again%';
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: circle->personal transition did not redact new_data'; END IF;

  PERFORM pg_catalog.set_config('lifecontext.user_id', v_bob_uid::text, true);
  SELECT count(*) INTO v_cnt FROM context.items WHERE id = v_id;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: bob still saw item after move back to v_alice'; END IF;

  SELECT count(*) INTO v_cnt FROM context.item_versions WHERE item_id = v_id;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: bob still saw item_versions after move back to v_alice'; END IF;

  SELECT count(*) INTO v_cnt FROM vault.secret_versions WHERE item_id = v_id;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: bob still saw vault.secret_versions after move back to v_alice'; END IF;

  RAISE NOTICE 'PASS: 02_versioning_and_audit.sql';
END $$;

ROLLBACK;

-- Versioning, Google Docs Restore, Diff-Only Audit, Redaction & Vault Hygiene

BEGIN;
\ir ../../helpers/files.sql
\ir ../../helpers/field.sql
\ir ../../helpers/blob.sql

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
  v_ssn UUID;
  v_pin UUID;
  v_new_pin UUID;
  v_shared_pin UUID;
  v_query TEXT;
  v_blocked       BOOLEAN;
  v_leaked        BOOLEAN;
BEGIN
  SET LOCAL ROLE myctx_user;
  PERFORM pg_catalog.set_config('myctx.user_id', v_alice_uid::text, true);
  PERFORM pg_catalog.set_config('myctx.scopes', 'console:full', true);
  PERFORM pg_catalog.set_config('myctx.actor', 'ci-test-agent', true);
  PERFORM pg_catalog.set_config('myctx.reason', 'initial draft', true);

  -- v1 insert with unnormalized tags + TIMESTAMPTZ starts_on/ends_on
  INSERT INTO context.documents (space, title, body, tags, starts_on, ends_on)
  VALUES (
    'v_alice', 'Trip Plan', 'Line 1: Flights',
    ARRAY['Travel', ' italy ', 'travel', ''],
    '2026-07-01 09:00:00+00', '2026-07-14 18:00:00+00'
  )
  RETURNING id, version, created_at, updated_at INTO v_id, v_ver, v_created_at, v_updated_at_1;

  IF v_ver <> 1 THEN RAISE EXCEPTION 'FAIL: expected v1, got %', v_ver; END IF;

  -- Confirm normalization (lowercase deduped sorted tags)
  SELECT count(*) INTO v_cnt FROM context.documents
  WHERE id = v_id AND title = 'Trip Plan' AND tags = ARRAY['italy', 'travel'];
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: normalization did not clean the tags'; END IF;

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

  -- Each value of a secret field is one version. The audit log never keeps a value.
  PERFORM pg_catalog.set_config('myctx.reason', 'initial secret', true);
  v_ssn := pg_temp.field(v_id, 'ssn', '123-45-6789');
  v_pin := pg_temp.field(v_id, 'pin', '9988');
  PERFORM pg_catalog.set_config('myctx.reason', 'rotate pin', true);
  v_new_pin := pg_temp.field(v_id, 'pin', '4455');
  IF NOT EXISTS (SELECT FROM pg_temp.fields WHERE id = v_pin AND value LIKE '%:9988' AND replaced AND archived_at IS NOT NULL)
    OR NOT EXISTS (
      SELECT FROM pg_temp.fields WHERE id = v_new_pin AND value LIKE '%:4455' AND archived_at IS NULL
        AND revision = 2 AND created_by = v_alice_uid
        AND entry_id = (SELECT entry_id FROM vault.field_versions WHERE id = v_pin)
    ) THEN RAISE EXCEPTION 'FAIL: wrong history of a replaced field'; END IF;

  -- A version never changes. Nobody can rewrite or delete history.
  FOREACH v_query IN ARRAY ARRAY[
    $q$UPDATE vault.field_versions SET value = 'v1:0000000000000000:x' WHERE id = $1$q$,
    $q$UPDATE vault.field_versions SET revision = 9 WHERE id = $1$q$,
    $q$UPDATE vault.field_versions SET replaced_at = NULL WHERE id = $2$q$,
    $q$DELETE FROM vault.field_versions WHERE id = $1$q$,
    $q$UPDATE vault.entries SET name = 'other' WHERE document_id = $3$q$,
    $q$UPDATE vault.entries SET is_secret = false WHERE document_id = $3$q$,
    $q$DELETE FROM vault.entries WHERE document_id = $3$q$,
    $q$SELECT vault.save_field($3, chr(10), 'v1:0000000000000000:x')$q$
  ] LOOP
    v_blocked := FALSE;
    BEGIN
      EXECUTE v_query USING v_new_pin, v_pin, v_id;
    EXCEPTION WHEN insufficient_privilege OR check_violation THEN v_blocked := TRUE;
    END;
    IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: allowed %', v_query; END IF;
  END LOOP;

  SELECT count(*) INTO v_cnt FROM context.audit_log
  WHERE document_id = v_id AND table_name = 'vault.entries' AND action = 'INSERT'
    AND changed_fields = ARRAY['name', 'value'] AND old_data IS NULL
    AND new_data ->> 'name' = 'pin' AND new_data ->> 'version_id' IN (v_pin::text, v_new_pin::text);
  IF v_cnt <> 2 THEN RAISE EXCEPTION 'FAIL: expected a record of each new value, got %', v_cnt; END IF;
  PERFORM pg_catalog.set_config('myctx.reason', 'populate tax form', true);
  PERFORM vault.log_secret_read(ARRAY[v_ssn, v_new_pin]);
  SELECT count(*) INTO v_cnt FROM context.audit_log
  WHERE document_id = v_id AND table_name = 'vault.entries' AND action = 'READ'
    AND space = 'v_alice' AND context.person_name(changed_by) = 'v_alice'
    AND actor_app = 'ci-test-agent' AND change_reason = 'populate tax form'
    AND changed_fields = ARRAY['pin', 'ssn'] AND old_data IS NULL
    AND new_data = jsonb_build_object('versions', ARRAY[v_ssn, v_new_pin]);
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: vault.log_secret_read did not record expected READ audit row'; END IF;
  IF EXISTS (
    SELECT FROM context.audit_log WHERE document_id = v_id AND concat(old_data, new_data) LIKE '%v1:0000000000000000%'
  ) THEN RAISE EXCEPTION 'FAIL: the audit log holds a value'; END IF;

  -- Nobody records a read of a version that does not exist.
  v_blocked := FALSE;
  BEGIN
    PERFORM vault.log_secret_read(ARRAY[v_ssn, uuidv7()]);
  EXCEPTION WHEN insufficient_privilege THEN v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: vault.log_secret_read accepted an unknown version'; END IF;

  -- Vault files: the checksum of the contents
  v_file_id := vault.save_file(
    v_id, 'scan.pdf', 'application/pdf', pg_temp.blob(convert_to('SUPER_BINARY_PAYLOAD', 'UTF8')), p_description => 'Front');
  SELECT checksum INTO v_sha FROM vault.file_versions WHERE id = v_file_id;
  IF v_sha IS DISTINCT FROM encode(sha256(convert_to('SUPER_BINARY_PAYLOAD', 'UTF8')), 'hex') THEN
    RAISE EXCEPTION 'FAIL: vault.file_versions checksum sha256 mismatch';
  END IF;

  -- Invalid mime_type rejected
  v_blocked := FALSE;
  BEGIN
    PERFORM vault.save_file(v_id, 'bad.jpg', 'JPG', NULL, p_external_uri => 'immich:asset/0195a800-0000-7000-8000-000000000001');
  EXCEPTION WHEN check_violation THEN v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: invalid mime_type JPG was allowed'; END IF;

  -- Row with neither contents nor external_uri rejected
  v_blocked := FALSE;
  BEGIN
    PERFORM vault.save_file(v_id, 'empty.pdf', 'application/pdf', NULL);
  EXCEPTION WHEN check_violation THEN v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: vault.file_versions row without contents or external_uri allowed'; END IF;

  -- A link to another system has no contents
  PERFORM vault.save_file(v_id, 'passport-paperless.pdf', 'application/pdf', NULL, p_description => 'Paperless scan', p_external_uri => 'paperless:doc/142');

  SELECT count(*) INTO v_cnt FROM pg_temp.files WHERE archived_at IS NULL AND document_id = v_id;
  IF v_cnt <> 2 THEN RAISE EXCEPTION 'FAIL: expected a stored file and a link in active files, got %', v_cnt; END IF;

  SELECT EXISTS (
    SELECT 1 FROM context.audit_log
    WHERE document_id = v_id AND table_name = 'vault.entries'
      AND (old_data::text LIKE '%SUPER_BINARY_PAYLOAD%' OR new_data::text LIKE '%SUPER_BINARY_PAYLOAD%')
  ) INTO v_leaked;
  IF v_leaked THEN RAISE EXCEPTION 'FAIL: vault.file_versions binary data leaked into audit_log'; END IF;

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

  -- Bob sees the secret fields that are current now, and no earlier value.
  IF (SELECT array_agg(id ORDER BY id) FROM pg_temp.fields WHERE document_id = v_id)
    IS DISTINCT FROM ARRAY[v_ssn, v_new_pin] THEN RAISE EXCEPTION 'FAIL: bob must see only the current values'; END IF;
  IF EXISTS (
    SELECT FROM context.audit_log WHERE document_id = v_id AND table_name = 'vault.entries'
      AND coalesce(new_data, old_data) ->> 'version_id' = v_pin::text
  ) THEN RAISE EXCEPTION 'FAIL: bob saw the record of an earlier value'; END IF;

  -- When Alice replaces a value, bob sees the new one and keeps the one that he could see.
  PERFORM pg_catalog.set_config('myctx.user_id', v_alice_uid::text, true);
  PERFORM pg_catalog.set_config('myctx.reason', 'shared pin update', true);
  v_shared_pin := pg_temp.field(v_id, 'pin', '7788');
  PERFORM pg_catalog.set_config('myctx.user_id', v_bob_uid::text, true);
  IF (SELECT array_agg(id ORDER BY id) FROM pg_temp.fields WHERE document_id = v_id)
    IS DISTINCT FROM ARRAY[v_ssn, v_new_pin, v_shared_pin] THEN RAISE EXCEPTION 'FAIL: bob lost a value or saw too much'; END IF;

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

  SELECT count(*) INTO v_cnt FROM vault.entries WHERE document_id = v_id;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: bob still saw vault.entries after move back to v_alice'; END IF;

END $$;

ROLLBACK;

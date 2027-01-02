-- Versions, going back to an earlier one, and what the change log keeps.

BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/files.sql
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
  v_first         UUID;
  v_ver           INTEGER;
  v_created_at    TIMESTAMPTZ;
  v_cnt           INTEGER;
  v_audit_before  INTEGER;
  v_query TEXT;
  v_state TEXT;
  v_blocked       BOOLEAN;
BEGIN
  SET LOCAL ROLE myctx_request;
  PERFORM pg_catalog.set_config('myctx.user_id', v_alice_uid::text, true);
  PERFORM pg_catalog.set_config('myctx.scopes', 'console:full', true);
  PERFORM pg_catalog.set_config('myctx.actor', 'ci-test-agent', true);
  PERFORM pg_catalog.set_config('myctx.reason', 'initial draft', true);

  -- v1 with unnormalized tags and dates
  v_id := context.add_record('document', 'v_alice', 'Trip Plan', 'Line 1: Flights', p_tags => ARRAY['Travel', ' italy ', 'travel', ''],
    p_starts => '2026-07-01 09:00:00+00', p_ends => '2026-07-14 18:00:00+00');
  SELECT revision, created_at INTO v_ver, v_created_at FROM context.records
  WHERE id = v_id AND title = 'Trip Plan' AND tags = ARRAY['italy', 'travel'] AND context.person_name(created_by) = 'v_alice';
  IF v_ver IS DISTINCT FROM 1 THEN RAISE EXCEPTION 'FAIL: expected revision 1 with clean tags, got %', v_ver; END IF;

  -- A save without a change (reordered tags, same values) counts nothing and logs nothing
  SELECT count(*) INTO v_audit_before FROM context.audit_log WHERE record_id = v_id;
  v_ver := pg_temp.save(v_id, p_tags => ARRAY['ITALY', 'travel']);
  IF v_ver <> 1 OR (SELECT count(*) FROM context.audit_log WHERE record_id = v_id) <> v_audit_before
     OR (SELECT count(*) FROM context.record_versions WHERE record_id = v_id) <> 1 THEN
    RAISE EXCEPTION 'FAIL: a save without a change left a trace, revision %', v_ver;
  END IF;

  -- A save must be based on the current revision
  FOREACH v_cnt IN ARRAY ARRAY[0, 999] LOOP
    v_state := NULL;
    BEGIN
      PERFORM context.save_record(v_id, v_cnt, NULL, NULL, p_body => 'Should not apply');
    EXCEPTION WHEN check_violation THEN GET STACKED DIAGNOSTICS v_state = PG_EXCEPTION_DETAIL;
    END;
    IF v_state IS DISTINCT FROM 'version_replaced' THEN RAISE EXCEPTION 'FAIL: revision % was accepted', v_cnt; END IF;
  END LOOP;

  PERFORM pg_catalog.set_config('myctx.reason', 'added hotels', true);
  v_ver := pg_temp.save(v_id, p_body => E'Line 1: Flights\nLine 2: Hotels');
  IF v_ver <> 2 THEN RAISE EXCEPTION 'FAIL: expected revision 2, got %', v_ver; END IF;

  -- Version 3 changes only the tags, and still holds the whole text
  v_ver := pg_temp.save(v_id, p_tags => ARRAY['italy', 'travel', '2026']);
  IF v_ver <> 3 OR NOT EXISTS (
    SELECT FROM context.record_versions WHERE record_id = v_id AND version = 3 AND replaced_at IS NULL
      AND body = E'Line 1: Flights\nLine 2: Hotels' AND tags = ARRAY['2026', 'italy', 'travel'] AND starts_on IS NOT NULL
  ) THEN RAISE EXCEPTION 'FAIL: wrong version 3 at revision %', v_ver; END IF;
  -- The version says who, with what and why. The log says what changed and points to it, without a text or a reason.
  IF (SELECT string_agg(format('%s %s %s %s %s', h.version, h.changed_by, h.actor_app, h.change_reason, h.changed_fields), '; ' ORDER BY h.version)
      FROM context.record_history h WHERE h.record_id = v_id) IS DISTINCT FROM
    '1 v_alice ci-test-agent initial draft {}; 2 v_alice ci-test-agent added hotels {body}; 3 v_alice ci-test-agent added hotels {tags}'
  THEN RAISE EXCEPTION 'FAIL: wrong history'; END IF;
  IF (SELECT count(*) FROM context.audit_log WHERE record_id = v_id AND version_id IS NOT NULL
        AND change_reason IS NULL AND old_data IS NULL AND new_data IS NULL) <> 3
     OR EXISTS (SELECT FROM context.audit_log WHERE concat(change_reason, changed_fields, old_data, new_data) ~ 'Flights|Trip Plan') THEN
    RAISE EXCEPTION 'FAIL: the log keeps a text or a reason';
  END IF;

  -- Archiving counts a revision and makes no version. The archived text cannot change.
  UPDATE context.records SET archived_at = now() WHERE id = v_id RETURNING revision INTO v_ver;
  IF v_ver <> 4 OR EXISTS (SELECT FROM context.active_documents WHERE id = v_id) THEN
    RAISE EXCEPTION 'FAIL: archived document is still active, revision %', v_ver;
  END IF;
  v_state := NULL;
  BEGIN
    PERFORM pg_temp.save(v_id, p_body => 'Should not apply');
  EXCEPTION WHEN check_violation THEN GET STACKED DIAGNOSTICS v_state = PG_EXCEPTION_DETAIL;
  END;
  IF v_state IS DISTINCT FROM 'record_archived' THEN RAISE EXCEPTION 'FAIL: an archived document was saved'; END IF;
  UPDATE context.records SET archived_at = NULL WHERE id = v_id RETURNING revision INTO v_ver;

  -- Going back to an earlier version adds one. Nothing is lost.
  PERFORM pg_catalog.set_config('myctx.reason', 'restore v1', true);
  SELECT id INTO v_first FROM context.record_versions WHERE record_id = v_id AND version = 1;
  v_ver := context.restore_version(v_id, v_ver, v_first);
  IF v_ver <> 6 OR NOT EXISTS (
    SELECT FROM context.active_documents WHERE id = v_id AND body = 'Line 1: Flights' AND tags = ARRAY['italy', 'travel'] AND created_at = v_created_at
  ) OR (SELECT count(*) FROM context.record_versions WHERE record_id = v_id) <> 4 THEN
    RAISE EXCEPTION 'FAIL: going back to version 1 gave revision %', v_ver;
  END IF;

  -- Vault files: the checksum of the contents
  v_file_id := pg_temp.file(v_id, 'scan.pdf', 'application/pdf', pg_temp.blob('SUPER_BINARY_PAYLOAD'), true, 'Front');
  IF NOT EXISTS (SELECT FROM pg_temp.files WHERE record_id = v_file_id AND version = 1 AND size_bytes = 20
    AND checksum = encode(sha256('SUPER_BINARY_PAYLOAD'), 'hex')) THEN
    RAISE EXCEPTION 'FAIL: wrong first version of a file';
  END IF;

  -- Nobody can write versions, texts or the log, or change what only a function may change.
  FOREACH v_query IN ARRAY ARRAY[
    'UPDATE context.record_versions SET body = ''x''',
    'UPDATE context.record_versions SET replaced_at = NULL',
    'DELETE FROM context.record_versions',
    'INSERT INTO context.record_versions (record_id, kind, version, title, body, tags) SELECT id, ''document'', 9, '''', '''', ''{}'' FROM context.records',
    'UPDATE context.record_texts SET body = ''x''',
    'DELETE FROM context.record_texts',
    'UPDATE context.records SET title = ''x''',
    'UPDATE context.records SET prefix = ''x''',
    'UPDATE context.records SET sensitive = false',
    'UPDATE context.records SET revision = 1',
    'UPDATE context.records SET created_by = NULL, created_at = ''2000-01-01''',
    'UPDATE context.records SET deleted_at = now(), purge_at = now()',
    'INSERT INTO context.records (kind, space, title) VALUES (''document'', ''v_alice'', ''x'')',
    'DELETE FROM context.records',
    'INSERT INTO context.audit_log (table_name, action, space) VALUES (''context.records'', ''INSERT'', ''v_alice'')',
    'UPDATE context.audit_log SET change_reason = ''tampered''',
    'DELETE FROM context.audit_log'
  ] LOOP
    v_blocked := FALSE;
    BEGIN
      EXECUTE v_query;
    EXCEPTION WHEN insufficient_privilege THEN v_blocked := TRUE;
    END;
    IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: allowed %', v_query; END IF;
  END LOOP;

  -- Everything else is logged with its values and its reason.
  PERFORM pg_catalog.set_config('myctx.reason', 'for the family', true);
  PERFORM pg_temp.save(v_id, p_prefix => 'Travel/2026');
  PERFORM pg_temp.sensitive(v_id);
  UPDATE context.records SET space = 'v_family' WHERE id = v_id;
  IF (SELECT string_agg(format('%s %s %s %s', changed_fields, old_data, new_data, change_reason), '; ' ORDER BY id)
      FROM (SELECT id, changed_fields, old_data, new_data, change_reason FROM context.audit_log WHERE record_id = v_id ORDER BY id DESC LIMIT 3) a) IS DISTINCT FROM
    '{prefix}   for the family; {sensitive} {"sensitive": false} {"sensitive": true} for the family; '
    || '{space} {"space": "v_alice"} {"space": "v_family"} for the family'
  THEN RAISE EXCEPTION 'FAIL: wrong entries for prefix, sensitive and space'; END IF;

  -- Bob joins with the move. He sees the current version, and nothing from before.
  PERFORM pg_catalog.set_config('myctx.user_id', v_bob_uid::text, true);
  IF (SELECT array_agg(version) FROM context.record_versions WHERE record_id = v_id) IS DISTINCT FROM ARRAY[4]
     OR (SELECT array_agg(changed_fields::text) FROM context.audit_log WHERE record_id = v_id AND table_name = 'context.records')
       IS DISTINCT FROM ARRAY['{space}'] THEN
    RAISE EXCEPTION 'FAIL: bob saw what happened before the document was shared';
  END IF;
  -- An earlier version that he cannot see cannot come back through him.
  v_blocked := FALSE;
  BEGIN
    PERFORM context.restore_version(v_id, (SELECT revision FROM context.records WHERE id = v_id), v_first);
  EXCEPTION WHEN insufficient_privilege THEN v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: bob brought back a version that he cannot see'; END IF;

  -- When Alice changes it, bob sees the new version and keeps the one that he could see.
  PERFORM pg_catalog.set_config('myctx.user_id', v_alice_uid::text, true);
  PERFORM pg_temp.save(v_id, p_body => 'Shared edit');
  PERFORM pg_catalog.set_config('myctx.user_id', v_bob_uid::text, true);
  IF (SELECT array_agg(version ORDER BY version) FROM context.record_versions WHERE record_id = v_id) IS DISTINCT FROM ARRAY[4, 5] THEN
    RAISE EXCEPTION 'FAIL: bob lost a version or saw too much';
  END IF;

  -- Alice moves it back. Bob sees nothing of it any more.
  PERFORM pg_catalog.set_config('myctx.user_id', v_alice_uid::text, true);
  UPDATE context.records SET space = 'v_alice' WHERE id = v_id;
  PERFORM pg_catalog.set_config('myctx.user_id', v_bob_uid::text, true);
  IF EXISTS (SELECT FROM context.records WHERE id = v_id) OR EXISTS (SELECT FROM context.record_versions WHERE record_id = v_id)
     OR EXISTS (SELECT FROM context.record_texts WHERE record_id = v_id) OR EXISTS (SELECT FROM context.audit_log WHERE record_id = v_id) THEN
    RAISE EXCEPTION 'FAIL: bob still saw the document after it moved back to v_alice';
  END IF;
END $$;

ROLLBACK;

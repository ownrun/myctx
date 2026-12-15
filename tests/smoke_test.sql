-- Transactional smoke test for RLS, space isolation, Google Docs versioning & restore,
-- tamper-proof audit_log, vault redaction, auto-sha256, ON CONFLICT upsert, and
-- multilingual/fuzzy context.search().
--
-- Self-contained: seeds temporary SQL users (`smoke_alice`, `smoke_bob`) inside a
-- transaction using the static `lifecontext_vault` capability role and rolls everything
-- back cleanly at the end (leaves ZERO data or roles behind).
--
-- Run as superuser `postgres` AFTER `cargo run -- migrate`:
--   psql -d context -v ON_ERROR_STOP=1 < tests/smoke_test.sql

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

-- This suite searches English and Russian text: configure both, whatever the database default is.
SELECT context.search_set_languages(ARRAY['english', 'russian']::REGCONFIG[]);

INSERT INTO context.users (username, display_name, enabled)
VALUES
  ('smoke_alice', 'Alice', TRUE),
  ('smoke_bob',   'Bob',   TRUE);

INSERT INTO context.circles (name, description, auto_co_own, created_by)
VALUES ('family_test', 'Smoke test joint circle', TRUE, 'smoke_alice')
ON CONFLICT (name) DO NOTHING;

INSERT INTO context.circle_members (circle, user_id, role, invited_by)
VALUES
  ('family_test', context.resolve_user_id('smoke_alice'), 'owner', 'smoke_alice'),
  ('family_test', context.resolve_user_id('smoke_bob'),   'owner', 'smoke_alice')
ON CONFLICT (circle, user_id) DO NOTHING;

DO $$
DECLARE
  v_alice_uid      UUID := context.resolve_user_id('smoke_alice');
  v_bob_uid        UUID := context.resolve_user_id('smoke_bob');
  v_alice_priv_id  UUID;
  v_bob_priv_id    UUID;
  v_fam_id         UUID;
  v_doc_id         UUID;
  v_file_sha       TEXT;
  v_ver            INTEGER;
  v_audit_before   INTEGER;
  v_audit_after    INTEGER;
  v_cnt            INTEGER;
  v_secret_leaked  BOOLEAN;
  v_redacted       BOOLEAN;
  v_body_in_diff   BOOLEAN;
  v_actor          TEXT;
  v_tamper_blocked BOOLEAN := FALSE;
  v_rls_blocked    BOOLEAN := FALSE;
BEGIN
  -- 1. Act as smoke_alice
  SET LOCAL ROLE lifecontext_vault;
  PERFORM pg_catalog.set_config('lifecontext.user_id', v_alice_uid::text, true);
  PERFORM pg_catalog.set_config('lifecontext.scopes', 'console:full', true);
  PERFORM pg_catalog.set_config('lifecontext.actor', 'smoke-test-alice', true);
  PERFORM pg_catalog.set_config('lifecontext.reason', 'initial seed', true);

  -- Insert a shared family passport + secret + file + personal note in space='smoke_alice'
  INSERT INTO context.items (space, tags, title, body, starts_on, ends_on)
  VALUES (
    'family_test', ARRAY['Alice', 'Passport', 'Travel', 'passport'],
    'Alice US Passport', E'- Country: US\n- Last 4: 4821\n\nBiometric passport issued in New York. Загранпаспорт.',
    '2022-05-01', '2032-05-01'
  )
  RETURNING id, version INTO v_fam_id, v_ver;
  IF v_ver <> 1 THEN RAISE EXCEPTION 'FAIL: expected initial version=1, got %', v_ver; END IF;

  INSERT INTO vault.secrets (item_id, data)
  VALUES (v_fam_id, '{"passport_number":"999994821"}'::jsonb);

  INSERT INTO vault.files (item_id, filename, description, data)
  VALUES (v_fam_id, 'passport.pdf', 'Bio page', decode('255044462d312e34', 'hex'))
  RETURNING checksum INTO v_file_sha;
  IF length(v_file_sha) <> 64 THEN
    RAISE EXCEPTION 'FAIL: vault.files checksum was not auto-computed (got %)', v_file_sha;
  END IF;
  SELECT count(*) INTO v_cnt FROM vault.active_files
  WHERE item_id = v_fam_id AND mime_type = 'application/pdf' AND has_data = TRUE;
  IF v_cnt <> 1 THEN
    RAISE EXCEPTION 'FAIL: vault.active_files did not auto-detect application/pdf';
  END IF;

  INSERT INTO context.items (space, tags, title, body)
  VALUES ('smoke_alice', ARRAY['career', 'story'], 'Alice Career Note', 'Scaling distributed systems interview prep')
  RETURNING id INTO v_alice_priv_id;

  -- Verify auto-version bump, diff-only old_data, full snapshot in item_versions,
  -- and non-destructive Google Docs-style restore via plain UPDATE ... FROM item_versions
  UPDATE context.items SET tags = ARRAY['career', 'systems'], body = 'Updated body v2'
  WHERE id = v_alice_priv_id
  RETURNING version INTO v_ver;
  IF v_ver <> 2 THEN RAISE EXCEPTION 'FAIL: expected version=2, got %', v_ver; END IF;

  UPDATE context.items SET tags = ARRAY['career', 'systems', 'staff'] WHERE id = v_alice_priv_id
  RETURNING version INTO v_ver;
  IF v_ver <> 3 THEN RAISE EXCEPTION 'FAIL: expected version=3, got %', v_ver; END IF;

  SELECT (old_data ? 'body') INTO v_body_in_diff
  FROM context.audit_log
  WHERE item_id = v_alice_priv_id AND item_version = 3;
  IF v_body_in_diff THEN
    RAISE EXCEPTION 'FAIL: old_data unexpectedly included unchanged body on tag-only update';
  END IF;

  UPDATE context.items i
  SET title = v.title, body = v.body, tags = v.tags,
      starts_on = v.starts_on, ends_on = v.ends_on, archived_at = NULL
  FROM context.item_versions v
  WHERE i.id = v_alice_priv_id AND v.item_id = i.id AND v.version = 1
  RETURNING i.version INTO v_ver;
  IF v_ver <> 4 THEN RAISE EXCEPTION 'FAIL: restore of v1 expected version=4, got %', v_ver; END IF;

  SELECT count(*) INTO v_cnt
  FROM context.items
  WHERE id = v_alice_priv_id AND body = 'Scaling distributed systems interview prep' AND tags = ARRAY['career', 'story'];
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: restore did not recover v1 body and tags'; END IF;

  -- Verify no-op update does NOT bump version or write audit_log
  SELECT count(*) INTO v_audit_before FROM context.audit_log WHERE item_id = v_alice_priv_id;
  UPDATE context.items SET tags = ARRAY['story', 'career'] WHERE id = v_alice_priv_id
  RETURNING version INTO v_ver;
  SELECT count(*) INTO v_audit_after FROM context.audit_log WHERE item_id = v_alice_priv_id;
  IF v_ver <> 4 OR v_audit_after <> v_audit_before THEN
    RAISE EXCEPTION 'FAIL: no-op update bumped version (%) or wrote audit row', v_ver;
  END IF;

  -- Confirm audit_log is tamper-proof
  BEGIN
    INSERT INTO context.audit_log (table_name, action, item_id, space, changed_by)
    VALUES ('context.items', 'INSERT', v_fam_id, 'family_test', 'fake');
  EXCEPTION WHEN insufficient_privilege THEN
    v_tamper_blocked := TRUE;
  END;
  IF NOT v_tamper_blocked THEN
    RAISE EXCEPTION 'FAIL: smoke_alice was able to insert directly into context.audit_log';
  END IF;

  -- Confirm search works for: FTS, body metadata ('4821'), typo ('pasport'), Russian ('загранпаспорт')
  SELECT count(*) INTO v_cnt FROM context.search('alice passport 4821', p_space => 'family_test');
  IF v_cnt < 1 THEN RAISE EXCEPTION 'FAIL: search failed on title+tags+4821'; END IF;

  SELECT count(*) INTO v_cnt FROM context.search('pasport', p_space => 'family_test');
  IF v_cnt < 1 THEN RAISE EXCEPTION 'FAIL: fuzzy search failed on typo pasport'; END IF;

  SELECT count(*) INTO v_cnt FROM context.search('загранпаспорт', p_space => 'family_test');
  IF v_cnt < 1 THEN RAISE EXCEPTION 'FAIL: Russian search failed'; END IF;

  -- Verify catalog groups by (space, tag)
  SELECT count(*) INTO v_cnt FROM context.catalog WHERE space = 'family_test' AND tag = 'passport';
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: catalog missing family_test/passport tag'; END IF;

  -- Test idempotent Google Doc upsert via ON CONFLICT on (space, external_key)
  INSERT INTO context.items (space, tags, title, body, external_key)
  VALUES (
    'family_test', ARRAY['travel', 'italy', '2026'],
    'Italy 2026 Trip Plan', E'Source: https://docs.google.com/document/d/gdoc-italy-2026/edit\n\nFlights and hotels for Rome and Florence.',
    'google_doc:gdoc-italy-2026'
  )
  RETURNING id INTO v_doc_id;

  SELECT count(*) INTO v_audit_before FROM context.audit_log WHERE item_id = v_doc_id;
  INSERT INTO context.items (space, tags, title, body, external_key)
  VALUES (
    'family_test', ARRAY['2026', 'italy', 'travel'],
    'Italy 2026 Trip Plan', E'Source: https://docs.google.com/document/d/gdoc-italy-2026/edit\n\nFlights and hotels for Rome and Florence.',
    'google_doc:gdoc-italy-2026'
  )
  ON CONFLICT (space, external_key)
    WHERE external_key IS NOT NULL AND archived_at IS NULL
  DO UPDATE SET tags = EXCLUDED.tags, title = EXCLUDED.title, body = EXCLUDED.body;
  SELECT count(*) INTO v_audit_after FROM context.audit_log WHERE item_id = v_doc_id;
  IF v_audit_after <> v_audit_before THEN
    RAISE EXCEPTION 'FAIL: idempotent re-import wrote a spurious audit row';
  END IF;

  -- 2. Switch to smoke_bob: verify isolation + shared family access
  PERFORM pg_catalog.set_config('lifecontext.user_id', v_bob_uid::text, true);
  PERFORM pg_catalog.set_config('lifecontext.actor', 'smoke-test-bob', true);

  SELECT count(*) INTO v_cnt FROM context.items WHERE id = v_alice_priv_id;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: smoke_bob saw smoke_alice personal item'; END IF;

  SELECT count(*) INTO v_cnt FROM context.search('distributed systems', p_space => 'smoke_alice');
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: smoke_bob search leaked smoke_alice personal item'; END IF;

  SELECT count(*) INTO v_cnt FROM context.audit_log WHERE item_id = v_alice_priv_id;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: smoke_bob saw smoke_alice personal audit_log'; END IF;

  BEGIN
    INSERT INTO context.items (space, title) VALUES ('smoke_alice', 'Sneaky');
  EXCEPTION WHEN insufficient_privilege THEN
    v_rls_blocked := TRUE;
  END;
  IF NOT v_rls_blocked THEN
    RAISE EXCEPTION 'FAIL: smoke_bob inserted into smoke_alice space';
  END IF;

  -- smoke_bob edits shared family item -> audit_log records changed_by = 'smoke_bob'
  PERFORM pg_catalog.set_config('lifecontext.reason', 'updated note after trip', true);
  UPDATE context.items SET body = body || E'\nUsed for Europe trip.' WHERE id = v_fam_id;

  SELECT changed_by INTO v_actor
  FROM context.recent_changes
  WHERE item_id = v_fam_id AND table_name = 'context.items' AND action = 'UPDATE'
  LIMIT 1;
  IF v_actor <> 'smoke_bob' THEN
    RAISE EXCEPTION 'FAIL: expected audit changed_by=smoke_bob, got %', v_actor;
  END IF;

  SELECT EXISTS (
    SELECT 1 FROM context.audit_log
    WHERE item_id = v_fam_id
      AND (old_data::text LIKE '%999994821%' OR new_data::text LIKE '%999994821%')
  ) INTO v_secret_leaked;
  IF v_secret_leaked THEN
    RAISE EXCEPTION 'FAIL: raw vault secret leaked into audit_log';
  END IF;

  INSERT INTO context.items (space, tags, title, body)
  VALUES ('smoke_bob', ARRAY['personal'], 'Bob Personal Note', 'Birthday surprise gift ideas')
  RETURNING id INTO v_bob_priv_id;

  UPDATE context.items SET archived_at = now() WHERE id = v_fam_id;
  SELECT count(*) INTO v_cnt FROM context.active_items WHERE id = v_fam_id;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: archived item still in active_items'; END IF;

  -- 3. Switch back to smoke_alice: verify isolation from smoke_bob's personal item
  PERFORM pg_catalog.set_config('lifecontext.user_id', v_alice_uid::text, true);
  SELECT count(*) INTO v_cnt FROM context.items WHERE id = v_bob_priv_id;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: smoke_alice saw smoke_bob personal item'; END IF;

  SELECT count(*) INTO v_cnt FROM context.audit_log WHERE item_id = v_bob_priv_id;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: smoke_alice saw smoke_bob personal audit_log'; END IF;

  -- Promote personal -> shared circle (tests dynamic redaction for any circle)
  UPDATE context.items SET space = 'family_test' WHERE id = v_alice_priv_id;

  PERFORM pg_catalog.set_config('lifecontext.user_id', v_bob_uid::text, true);
  SELECT count(*) INTO v_cnt FROM context.items WHERE id = v_alice_priv_id;
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: promoted item not visible to smoke_bob'; END IF;

  SELECT EXISTS (
    SELECT 1 FROM context.audit_log
    WHERE item_id = v_alice_priv_id
      AND action = 'UPDATE'
      AND (old_data->>'redacted')::boolean = TRUE
  ) INTO v_redacted;
  IF NOT v_redacted THEN RAISE EXCEPTION 'FAIL: personal->family_test promotion did not redact old_data'; END IF;

  RAISE NOTICE 'ALL SMOKE TESTS PASSED!';
END $$;

ROLLBACK;

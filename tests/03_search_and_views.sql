-- SQL Test Suite 03: Multilingual Search (EN + RU FTS, Title Boost, Fallback Fuzzy, Snippets),
-- Views (catalog, expiring_soon, active_items), and Idempotent ON CONFLICT Upserts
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

-- This suite searches English and Russian text: configure both, whatever the database default is.
SELECT context.search_set_languages(ARRAY['english', 'russian']::REGCONFIG[]);

INSERT INTO context.users (username, display_name, enabled)
VALUES ('s_alice', 'Alice', TRUE);

INSERT INTO context.circles (name, description, auto_co_own, created_by)
VALUES ('s_family', 'Search test circle', FALSE, 's_alice')
ON CONFLICT (name) DO NOTHING;

INSERT INTO context.circle_members (circle, user_id, role, invited_by)
VALUES ('s_family', context.resolve_user_id('s_alice'), 'owner', 's_alice')
ON CONFLICT (circle, user_id) DO NOTHING;

DO $$
DECLARE
  v_alice_uid    UUID := context.resolve_user_id('s_alice');
  v_top_title    TEXT;
  v_snippet      TEXT;
  v_cnt          INTEGER;
  v_doc_id       UUID;
  v_audit_before INTEGER;
  v_audit_after  INTEGER;
BEGIN
  SET LOCAL ROLE lifecontext_user;
  PERFORM pg_catalog.set_config('lifecontext.user_id', v_alice_uid::text, true);
  PERFORM pg_catalog.set_config('lifecontext.scopes', 'context:read,context:write', true);

  -- Dedicated short doc whose title matches "Widget Benchmarking"
  INSERT INTO context.items (space, title, body, tags)
  VALUES (
    's_family',
    'Widget Benchmarking Platform',
    'Internal on-device benchmarking harness for latency and throughput testing.',
    ARRAY['widget', 'benchmark', 'perf']
  );

  -- Much longer doc that casually mentions widget/benchmark/perf once
  INSERT INTO context.items (space, title, body, tags)
  VALUES (
    's_family',
    'General Annual Summary 2026',
    repeat('Quarterly planning meetings, budget reviews, and team updates across the organization. ', 80)
      || 'Also ran one benchmark on Widget with perf profiling.',
    ARRAY['summary', '2026']
  );

  -- Bilingual Russian + accented Latin + passport metadata
  INSERT INTO context.items (space, title, body, tags, starts_on, ends_on)
  VALUES (
    's_family',
    'Alice US Passport - José',
    E'- Country: US\n- Last 4: 4821\n\nБиометрический загранпаспорт. Ёлка и паром.',
    ARRAY['alice', 'passport'],
    now() - interval '2 years',
    now() + interval '120 days'
  );

  -- Completed past travel trip (must NOT appear in expiring_soon)
  INSERT INTO context.items (space, title, body, tags, starts_on, ends_on)
  VALUES (
    's_family',
    'Summer Trip 2025',
    'Mountain cabins and coastal hiking.',
    ARRAY['travel', 'summer'],
    now() - interval '200 days',
    now() - interval '190 days'
  );

  -- Overdue non-travel document (MUST appear in expiring_soon with negative days_left)
  INSERT INTO context.items (space, title, body, tags, ends_on)
  VALUES (
    's_family',
    'Expired Car Insurance',
    'Needs immediate renewal.',
    ARRAY['insurance', 'car'],
    now() - interval '5 days'
  );

  -- Untagged item + archived item
  INSERT INTO context.items (space, title, body)
  VALUES ('s_family', 'Quick Scratchpad', 'Unlabeled reminder');

  INSERT INTO context.items (space, title, body, archived_at)
  VALUES ('s_family', 'Archived Secret Keyword XYZ987', 'Old archived text XYZ987', now());

  -- 1. Title + FTS relevance: dedicated Widget doc must rank #1
  SELECT title, snippet INTO v_top_title, v_snippet
  FROM context.search('perf widget benchmark', p_space => 's_family', p_limit => 5)
  LIMIT 1;
  IF v_top_title <> 'Widget Benchmarking Platform' THEN
    RAISE EXCEPTION 'FAIL: expected Widget Benchmarking Platform at #1, got %', v_top_title;
  END IF;
  IF position(E'\n' IN v_snippet) > 0 OR length(v_snippet) > 260 THEN
    RAISE EXCEPTION 'FAIL: snippet was multiline or >260 chars: %', v_snippet;
  END IF;

  -- 2. Russian stemming + unaccent + Latin accent unaccent
  SELECT count(*) INTO v_cnt FROM context.search('загранпаспорта елка', p_space => 's_family');
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: Russian + unaccent search expected 1 hit, got %', v_cnt; END IF;

  SELECT count(*) INTO v_cnt FROM context.search('Jose 4821', p_space => 's_family');
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: unaccented Jose + 4821 search expected 1 hit, got %', v_cnt; END IF;

  -- 3. Fuzzy typo matches 'pasport' -> passport, while unrelated query returns 0 rows (no false positives!)
  SELECT count(*) INTO v_cnt FROM context.search('pasport', p_space => 's_family');
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: fuzzy typo pasport expected 1 hit, got %', v_cnt; END IF;

  SELECT count(*) INTO v_cnt FROM context.search('quantum_banana_nonexistent', p_space => 's_family');
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: unrelated query returned % false positive(s)', v_cnt; END IF;

  -- 4. Archived items excluded by default, included when p_include_archived => TRUE
  SELECT count(*) INTO v_cnt FROM context.search('XYZ987', p_space => 's_family');
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: archived item appeared in default search'; END IF;

  SELECT count(*) INTO v_cnt FROM context.search('XYZ987', p_space => 's_family', p_include_archived => TRUE);
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: archived item missing when p_include_archived=TRUE'; END IF;

  -- 5. Browse mode (p_query => NULL) with tag filter
  SELECT count(*) INTO v_cnt FROM context.search(p_space => 's_family', p_tags => ARRAY['passport']);
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: browse mode with tag filter expected 1, got %', v_cnt; END IF;

  -- 6. Catalog includes tag counts AND (untagged) bucket
  SELECT count(*) INTO v_cnt FROM context.catalog WHERE space = 's_family' AND tag = '(untagged)';
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: catalog missing (untagged) bucket'; END IF;

  -- 7. expiring_soon includes upcoming passport + overdue insurance, excludes completed travel trip
  SELECT count(*) INTO v_cnt FROM context.expiring_soon WHERE space = 's_family';
  IF v_cnt <> 2 THEN RAISE EXCEPTION 'FAIL: expiring_soon expected 2 items (passport + overdue insurance), got %', v_cnt; END IF;

  SELECT count(*) INTO v_cnt FROM context.expiring_soon WHERE space = 's_family' AND title = 'Summer Trip 2025';
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: completed travel trip appeared in expiring_soon'; END IF;

  SELECT count(*) INTO v_cnt FROM context.expiring_soon WHERE space = 's_family' AND title = 'Expired Car Insurance' AND days_left < 0;
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: overdue insurance missing negative days_left'; END IF;

  -- 8. Idempotent ON CONFLICT (space, external_key) upsert
  INSERT INTO context.items (space, tags, title, body, external_key)
  VALUES ('s_family', ARRAY['google_doc'], 'Doc A', 'Body 1', 'google_doc:doc-a')
  RETURNING id INTO v_doc_id;

  SELECT count(*) INTO v_audit_before FROM context.audit_log WHERE item_id = v_doc_id;
  INSERT INTO context.items (space, tags, title, body, external_key)
  VALUES ('s_family', ARRAY['google_doc'], 'Doc A', 'Body 1', 'google_doc:doc-a')
  ON CONFLICT (space, external_key) WHERE external_key IS NOT NULL AND archived_at IS NULL
  DO UPDATE SET tags = EXCLUDED.tags, title = EXCLUDED.title, body = EXCLUDED.body;
  SELECT count(*) INTO v_audit_after FROM context.audit_log WHERE item_id = v_doc_id;
  IF v_audit_after <> v_audit_before THEN
    RAISE EXCEPTION 'FAIL: identical ON CONFLICT upsert wrote spurious audit row';
  END IF;

  INSERT INTO context.items (space, tags, title, body, external_key)
  VALUES ('s_family', ARRAY['google_doc'], 'Doc A', 'Body 2', 'google_doc:doc-a')
  ON CONFLICT (space, external_key) WHERE external_key IS NOT NULL AND archived_at IS NULL
  DO UPDATE SET tags = EXCLUDED.tags, title = EXCLUDED.title, body = EXCLUDED.body;
  SELECT count(*) INTO v_cnt FROM context.items WHERE id = v_doc_id AND version = 2 AND body = 'Body 2';
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: modified ON CONFLICT upsert did not bump to v2'; END IF;

  RAISE NOTICE 'PASS: 03_search_and_views.sql';
END $$;

ROLLBACK;

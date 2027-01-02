-- Multilingual Search (EN + RU FTS, Title Boost, Fallback Fuzzy, Snippets),
-- Views (catalog, expiring_soon), and Idempotent ON CONFLICT Upserts

BEGIN;
\ir ../../helpers/records.sql

-- This suite searches English and Russian text: configure both, whatever the database default is.
SELECT context.search_set_languages(ARRAY['english', 'russian']::REGCONFIG[]);

INSERT INTO context.users (username) VALUES ('s_alice');

INSERT INTO context.circles (name, created_by) VALUES ('s_family', context.resolve_user_id('s_alice'));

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
  SET LOCAL ROLE myctx_request;
  PERFORM pg_catalog.set_config('myctx.user_id', v_alice_uid::text, true);
  PERFORM pg_catalog.set_config('myctx.scopes', 'context:read,context:write,vault:read,vault:write', true);

  -- Dedicated short doc whose title matches "Widget Benchmarking"
  PERFORM context.add_record('document', 's_family', 'Widget Benchmarking Platform', 'Internal on-device benchmarking harness for latency and throughput testing.', p_tags => ARRAY['widget', 'benchmark', 'perf']);

  -- Much longer doc that casually mentions widget/benchmark/perf once
  PERFORM context.add_record('document', 's_family', 'General Annual Summary 2026', repeat('Quarterly planning meetings, budget reviews, and team updates across the organization. ', 80)
      || 'Also ran one benchmark on Widget with perf profiling.', p_tags => ARRAY['summary', '2026']);

  -- Bilingual Russian + accented Latin + passport metadata
  PERFORM context.add_record('document', 's_family', 'Alice US Passport - José', E'- Country: US\n- Last 4: 4821\n\nБиометрический загранпаспорт. Ёлка и паром.', p_tags => ARRAY['alice', 'passport'], p_starts => now() - interval '2 years', p_ends => now() + interval '120 days');

  -- Completed past travel trip (must NOT appear in expiring_soon)
  PERFORM context.add_record('document', 's_family', 'Summer Trip 2025', 'Mountain cabins and coastal hiking.', p_tags => ARRAY['travel', 'summer'], p_starts => now() - interval '200 days', p_ends => now() - interval '190 days');

  -- Overdue non-travel document (MUST appear in expiring_soon with negative days_left)
  PERFORM context.add_record('document', 's_family', 'Expired Car Insurance', 'Needs immediate renewal.', p_tags => ARRAY['insurance', 'car'], p_ends => now() - interval '5 days');

  -- Untagged document + archived document
  PERFORM context.add_record('document', 's_family', 'Quick Scratchpad', 'Unlabeled reminder');

  v_doc_id := context.add_record('document', 's_family', 'Archived Secret Keyword XYZ987', 'Old archived text XYZ987');
  UPDATE context.records SET archived_at = now() WHERE id = v_doc_id;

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

  SELECT count(*) INTO v_cnt FROM context.search('alice passport 4821', p_space => 's_family');
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: title, tags and body search expected 1 hit, got %', v_cnt; END IF;

  -- 3. Fuzzy typo matches 'pasport' -> passport, while unrelated query returns 0 rows (no false positives!)
  SELECT count(*) INTO v_cnt FROM context.search('pasport', p_space => 's_family');
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: fuzzy typo pasport expected 1 hit, got %', v_cnt; END IF;

  SELECT count(*) INTO v_cnt FROM context.search('quantum_banana_nonexistent', p_space => 's_family');
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: unrelated query returned % false positive(s)', v_cnt; END IF;

  -- 4. Archived documents excluded by default, included when p_include_archived => TRUE
  SELECT count(*) INTO v_cnt FROM context.search('XYZ987', p_space => 's_family');
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: archived document appeared in default search'; END IF;

  SELECT count(*) INTO v_cnt FROM context.search('XYZ987', p_space => 's_family', p_include_archived => TRUE);
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: archived document missing when p_include_archived=TRUE'; END IF;

  -- 5. Browse mode (p_query => NULL) with tag filter
  SELECT count(*) INTO v_cnt FROM context.search(p_space => 's_family', p_tags => ARRAY['passport']);
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: browse mode with tag filter expected 1, got %', v_cnt; END IF;

  -- A file counts on its own and expires like a document
  PERFORM context.add_record('file', 's_family', 'visa.pdf', p_mime => 'application/pdf', p_uri => 'https://files.example.com/visa',
    p_tags => ARRAY['passport'], p_ends => now() + interval '30 days');

  -- 6. Catalog includes tag counts AND (untagged) bucket
  SELECT count(*) INTO v_cnt FROM context.catalog WHERE space = 's_family' AND tag = 'passport' AND document_count = 1 AND file_count = 1;
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: catalog missing passport tag or wrong counts'; END IF;

  SELECT count(*) INTO v_cnt FROM context.catalog WHERE space = 's_family' AND tag = '(untagged)';
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: catalog missing (untagged) bucket'; END IF;

  -- 7. expiring_soon includes upcoming passport and visa + overdue insurance, excludes completed travel trip
  SELECT count(*) INTO v_cnt FROM context.expiring_soon WHERE space = 's_family';
  IF v_cnt <> 3 THEN RAISE EXCEPTION 'FAIL: expiring_soon expected 3 records (passport + visa + overdue insurance), got %', v_cnt; END IF;

  SELECT count(*) INTO v_cnt FROM context.expiring_soon WHERE space = 's_family' AND title = 'Summer Trip 2025';
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: completed travel trip appeared in expiring_soon'; END IF;

  SELECT count(*) INTO v_cnt FROM context.expiring_soon WHERE space = 's_family' AND title = 'Expired Car Insurance' AND days_left < 0;
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: overdue insurance missing negative days_left'; END IF;

  -- 8. Reordering tags is a no-op
  v_doc_id := context.add_record('document', 's_family', 'Doc A', 'Body 1', p_tags => ARRAY['google_doc', 'travel']);

  SELECT count(*) INTO v_audit_before FROM context.audit_log WHERE record_id = v_doc_id;
  PERFORM pg_temp.save(v_doc_id, p_tags => ARRAY['travel', 'google_doc'], p_title => 'Doc A', p_body => 'Body 1');
  SELECT count(*) INTO v_audit_after FROM context.audit_log WHERE record_id = v_doc_id;
  IF v_audit_after <> v_audit_before THEN
    RAISE EXCEPTION 'FAIL: reordering tags wrote spurious audit row';
  END IF;

  PERFORM pg_temp.save(v_doc_id, p_body => 'Body 2');
  SELECT count(*) INTO v_cnt FROM context.records JOIN context.record_texts ON record_id = id
  WHERE id = v_doc_id AND revision = 2 AND body = 'Body 2';
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: a changed body did not bump the revision'; END IF;

END $$;

ROLLBACK;

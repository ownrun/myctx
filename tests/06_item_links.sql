-- SQL Test Suite 06: Typed Directional Item Links (`context.item_links`),
-- Two-Sided Privacy-Safe RLS, Leak-Free Audit Log & Read-Only Enforcement.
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
  ('l_alice', 'Alice', TRUE),
  ('l_bob',   'Bob',   TRUE),
  ('l_carol', 'Carol', TRUE);

DO $$
DECLARE
  v_alice_uid    UUID := context.resolve_user_id('l_alice');
  v_bob_uid      UUID := context.resolve_user_id('l_bob');
  v_carol_uid    UUID := context.resolve_user_id('l_carol');
  v_home_doc     UUID;
  v_home_doc2    UUID;
  v_priv_doc     UUID;
  v_shared_ro    UUID;
  v_carol_doc    UUID;
  v_cnt          INTEGER;
  v_audit_before INTEGER;
  v_audit_after  INTEGER;
  v_note         TEXT;
  v_rel          TEXT;
  v_rows         INTEGER;
  v_blocked      BOOLEAN;
BEGIN
  -- ==========================================================================
  -- 1. Setup Circle & Documents
  -- ==========================================================================
  SET LOCAL ROLE lifecontext_user;
  PERFORM pg_catalog.set_config('lifecontext.user_id', v_alice_uid::text, true);
  PERFORM pg_catalog.set_config('lifecontext.scopes', 'console:full', true);
  PERFORM pg_catalog.set_config('lifecontext.actor', 'item-links-test', true);
  PERFORM pg_catalog.set_config('lifecontext.reason', 'setup item links test', true);

  INSERT INTO context.circles (name, description, auto_co_own)
  VALUES ('l_home', 'Test joint circle', TRUE);
  INSERT INTO context.circle_members (circle, user_id, role)
  VALUES ('l_home', v_bob_uid, 'owner');

  INSERT INTO context.items (space, title, body, tags)
  VALUES ('l_home', 'Relocation Dossier', 'Master relocation dossier', ARRAY['relocation'])
  RETURNING id INTO v_home_doc;

  INSERT INTO context.items (space, title, body, tags)
  VALUES ('l_home', 'Joint Lease 2026', 'Proof of residence', ARRAY['housing'])
  RETURNING id INTO v_home_doc2;

  INSERT INTO context.items (space, title, body, tags)
  VALUES ('l_alice', 'Private Legal Notes', 'Confidential private memo', ARRAY['legal'])
  RETURNING id INTO v_priv_doc;

  INSERT INTO context.items (space, title, body, tags)
  VALUES ('l_home', 'Passport 2026', 'Shared read-only with carol', ARRAY['passport'])
  RETURNING id INTO v_shared_ro;

  INSERT INTO context.item_members (item_id, user_id, role)
  VALUES (v_shared_ro, v_carol_uid, 'read');

  -- ==========================================================================
  -- 2. Link / Normalization / Note Update / No-Op Audit Skip / Validation Guards
  -- ==========================================================================
  INSERT INTO context.item_links (from_id, to_id, relation, note)
  VALUES (v_home_doc2, v_home_doc, '  Evidence_For  ', '  Joint lease exhibit A  ');

  SELECT relation, note INTO v_rel, v_note
  FROM context.item_links
  WHERE from_id = v_home_doc2 AND to_id = v_home_doc;

  IF v_rel <> 'evidence_for' OR v_note <> 'Joint lease exhibit A' THEN
    RAISE EXCEPTION 'FAIL: expected normalized relation/note, got % / %', v_rel, v_note;
  END IF;

  SELECT COUNT(*) INTO v_audit_before
  FROM context.audit_log
  WHERE table_name = 'context.item_links' AND item_id = v_home_doc2;
  IF v_audit_before <> 1 THEN
    RAISE EXCEPTION 'FAIL: expected 1 audit row on INSERT, got %', v_audit_before;
  END IF;

  -- No-op UPDATE (same note after trim) must NOT emit an audit row
  UPDATE context.item_links
  SET note = '  Joint lease exhibit A  '
  WHERE from_id = v_home_doc2 AND to_id = v_home_doc AND relation = 'evidence_for';

  SELECT COUNT(*) INTO v_audit_after
  FROM context.audit_log
  WHERE table_name = 'context.item_links' AND item_id = v_home_doc2;
  IF v_audit_after <> v_audit_before THEN
    RAISE EXCEPTION 'FAIL: no-op note update unexpectedly emitted audit row';
  END IF;

  -- Meaningful note update emits an UPDATE audit row (and keeps key columns immutable)
  UPDATE context.item_links
  SET note = 'Joint lease exhibit B', relation = 'supersedes'
  WHERE from_id = v_home_doc2 AND to_id = v_home_doc AND relation = 'evidence_for';

  SELECT relation, note INTO v_rel, v_note
  FROM context.item_links
  WHERE from_id = v_home_doc2 AND to_id = v_home_doc;
  IF v_rel <> 'evidence_for' OR v_note <> 'Joint lease exhibit B' THEN
    RAISE EXCEPTION 'FAIL: relation should remain immutable and note updated; got % / %', v_rel, v_note;
  END IF;

  SELECT COUNT(*) INTO v_audit_after
  FROM context.audit_log
  WHERE table_name = 'context.item_links' AND item_id = v_home_doc2 AND action = 'UPDATE';
  IF v_audit_after <> 1 THEN
    RAISE EXCEPTION 'FAIL: expected 1 UPDATE audit row, got %', v_audit_after;
  END IF;

  -- Self-link MUST be rejected
  v_blocked := FALSE;
  BEGIN
    INSERT INTO context.item_links (from_id, to_id, relation)
    VALUES (v_home_doc, v_home_doc, 'related_to');
  EXCEPTION WHEN check_violation THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: self-link was allowed'; END IF;

  -- Invalid relation slugs MUST be rejected
  FOREACH v_rel IN ARRAY ARRAY['', 'bad-dash', '1starts_digit', repeat('a', 33), 'has space'] LOOP
    v_blocked := FALSE;
    BEGIN
      INSERT INTO context.item_links (from_id, to_id, relation)
      VALUES (v_home_doc, v_home_doc2, v_rel);
    EXCEPTION WHEN check_violation THEN
      v_blocked := TRUE;
    END;
    IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: invalid relation % was allowed', v_rel; END IF;
  END LOOP;

  -- Overlong note (> 500 chars) MUST be rejected
  v_blocked := FALSE;
  BEGIN
    INSERT INTO context.item_links (from_id, to_id, relation, note)
    VALUES (v_home_doc, v_home_doc2, 'related_to', repeat('x', 501));
  EXCEPTION WHEN check_violation THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: 501-char note was allowed'; END IF;

  -- ==========================================================================
  -- 3. Two-Sided Privacy-Safe RLS (item_links AND audit_log)
  -- ==========================================================================
  -- Alice links shared home doc -> private alice doc AND private alice doc -> shared home doc
  INSERT INTO context.item_links (from_id, to_id, relation, note)
  VALUES
    (v_home_doc, v_priv_doc, 'related_to', 'SECRET PRIVATE NOTE 1'),
    (v_priv_doc, v_home_doc, 'part_of',    'SECRET PRIVATE NOTE 2');

  -- Alice sees all 3 links and their audit rows
  SELECT COUNT(*) INTO v_cnt FROM context.item_links;
  IF v_cnt <> 3 THEN
    RAISE EXCEPTION 'FAIL: alice expected 3 links, got %', v_cnt;
  END IF;

  -- Bob (co-owner of l_home, NO access to v_priv_doc) MUST see ONLY the shared-to-shared link
  PERFORM pg_catalog.set_config('lifecontext.user_id', v_bob_uid::text, true);

  SELECT COUNT(*) INTO v_cnt FROM context.item_links;
  IF v_cnt <> 1 THEN
    RAISE EXCEPTION 'FAIL: bob expected 1 link (shared-to-shared only), got %', v_cnt;
  END IF;

  -- CRITICAL: Bob MUST see ZERO audit_log rows referencing v_priv_doc (no to_id or note leak!)
  SELECT COUNT(*) INTO v_cnt
  FROM context.audit_log
  WHERE table_name = 'context.item_links'
    AND (
      item_id = v_priv_doc
      OR (new_data->>'to_id')::UUID = v_priv_doc
      OR (old_data->>'to_id')::UUID = v_priv_doc
      OR COALESCE(new_data->>'note', '') LIKE '%SECRET PRIVATE NOTE%'
    );
  IF v_cnt <> 0 THEN
    RAISE EXCEPTION 'FAIL: private link leaked into bob audit_log (% rows)', v_cnt;
  END IF;

  -- Bob DOES see the shared-to-shared link's audit rows (INSERT + UPDATE = 2)
  SELECT COUNT(*) INTO v_cnt
  FROM context.audit_log
  WHERE table_name = 'context.item_links' AND item_id = v_home_doc2;
  IF v_cnt <> 2 THEN
    RAISE EXCEPTION 'FAIL: bob expected 2 audit rows for shared-to-shared link, got %', v_cnt;
  END IF;

  -- ==========================================================================
  -- 4. Read-Only Enforcement & Cross-Role Linking Semantics
  -- ==========================================================================
  PERFORM pg_catalog.set_config('lifecontext.user_id', v_carol_uid::text, true);
  PERFORM pg_catalog.set_config('lifecontext.actor', 'item-links-test', true);
  PERFORM pg_catalog.set_config('lifecontext.reason', 'carol link checks', true);

  INSERT INTO context.items (space, title, body, tags)
  VALUES ('l_carol', 'Carol Renewed Passport', 'New passport record', ARRAY['passport'])
  RETURNING id INTO v_carol_doc;

  -- Carol CAN link her own writable doc -> read-only shared doc (from >= 2, to >= 1)
  INSERT INTO context.item_links (from_id, to_id, relation, note)
  VALUES (v_carol_doc, v_shared_ro, 'supersedes', 'Renewed in 2026');

  -- Carol CAN update note & delete her own outgoing link
  UPDATE context.item_links
  SET note = 'Renewed in May 2026'
  WHERE from_id = v_carol_doc AND to_id = v_shared_ro AND relation = 'supersedes';
  GET DIAGNOSTICS v_rows = ROW_COUNT;
  IF v_rows <> 1 THEN
    RAISE EXCEPTION 'FAIL: carol could not update own outgoing link';
  END IF;

  DELETE FROM context.item_links
  WHERE from_id = v_carol_doc AND to_id = v_shared_ro AND relation = 'supersedes';
  GET DIAGNOSTICS v_rows = ROW_COUNT;
  IF v_rows <> 1 THEN
    RAISE EXCEPTION 'FAIL: carol could not delete own outgoing link';
  END IF;

  -- Carol CANNOT create an outgoing link from read-only v_shared_ro
  v_blocked := FALSE;
  BEGIN
    INSERT INTO context.item_links (from_id, to_id, relation)
    VALUES (v_shared_ro, v_carol_doc, 'related_to');
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: read-only user was allowed to insert outgoing link from v_shared_ro';
  END IF;

  -- Carol CANNOT create an outgoing link to an inaccessible private doc (existence/ACL protection)
  v_blocked := FALSE;
  BEGIN
    INSERT INTO context.item_links (from_id, to_id, relation)
    VALUES (v_carol_doc, v_priv_doc, 'related_to');
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: user was allowed to link to inaccessible target v_priv_doc';
  END IF;

  -- Alice attaches an outgoing link from v_shared_ro -> v_home_doc
  -- Share v_home_doc read-only with carol so carol can SEE the link, then verify carol CANNOT update/delete it!
  PERFORM pg_catalog.set_config('lifecontext.user_id', v_alice_uid::text, true);
  INSERT INTO context.item_members (item_id, user_id, role)
  VALUES (v_home_doc, v_carol_uid, 'read');
  INSERT INTO context.item_links (from_id, to_id, relation, note)
  VALUES (v_shared_ro, v_home_doc, 'part_of', 'Included in dossier');

  PERFORM pg_catalog.set_config('lifecontext.user_id', v_carol_uid::text, true);
  SELECT COUNT(*) INTO v_cnt
  FROM context.item_links
  WHERE from_id = v_shared_ro AND to_id = v_home_doc;
  IF v_cnt <> 1 THEN
    RAISE EXCEPTION 'FAIL: carol should be able to SELECT link when both sides are readable, got %', v_cnt;
  END IF;

  -- Carol CANNOT update or delete outgoing link on read-only v_shared_ro (RLS USING filters to 0 rows)
  UPDATE context.item_links
  SET note = 'tampered'
  WHERE from_id = v_shared_ro AND to_id = v_home_doc;
  GET DIAGNOSTICS v_rows = ROW_COUNT;
  IF v_rows <> 0 THEN
    RAISE EXCEPTION 'FAIL: read-only user updated outgoing link on v_shared_ro';
  END IF;

  DELETE FROM context.item_links
  WHERE from_id = v_shared_ro AND to_id = v_home_doc;
  GET DIAGNOSTICS v_rows = ROW_COUNT;
  IF v_rows <> 0 THEN
    RAISE EXCEPTION 'FAIL: read-only user deleted outgoing link on v_shared_ro';
  END IF;

  -- ==========================================================================
  -- 5. Proxy Role Zero-Grant Check
  -- ==========================================================================
  RESET ROLE;
  IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'lifecontext_mcp') THEN
    IF pg_catalog.has_table_privilege('lifecontext_mcp', 'context.item_links', 'SELECT')
       OR pg_catalog.has_table_privilege('lifecontext_mcp', 'context.item_links', 'INSERT')
       OR pg_catalog.has_table_privilege('lifecontext_mcp', 'context.item_links', 'UPDATE')
       OR pg_catalog.has_table_privilege('lifecontext_mcp', 'context.item_links', 'DELETE') THEN
      RAISE EXCEPTION 'FAIL: lifecontext_mcp unexpectedly has privilege on context.item_links';
    END IF;
  END IF;

  RAISE NOTICE 'ALL 06_item_links TESTS PASSED';
END $$;

ROLLBACK;

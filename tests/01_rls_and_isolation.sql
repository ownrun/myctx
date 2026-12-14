-- SQL Test Suite 01: RLS, Circle & Personal Isolation, Vault Inheritance, and Zero-DDL Circles
-- Transactional: rolls back cleanly leaving zero rows or roles behind.

BEGIN;

CREATE ROLE t_alice       NOLOGIN;
CREATE ROLE t_bob         NOLOGIN;
CREATE ROLE t_kid_novault NOLOGIN;

GRANT USAGE ON SCHEMA context TO t_alice, t_bob, t_kid_novault;
GRANT SELECT, INSERT, UPDATE ON context.items, context.circles TO t_alice, t_bob, t_kid_novault;
GRANT SELECT, INSERT, UPDATE, DELETE ON
  context.circle_members, context.item_members, context.item_circles
TO t_alice, t_bob, t_kid_novault;
GRANT SELECT ON
  context.audit_log, context.active_items, context.catalog,
  context.expiring_soon, context.recent_changes, context.item_versions
TO t_alice, t_bob, t_kid_novault;
GRANT EXECUTE ON FUNCTION
  context.role_rank(TEXT),
  context.my_circle_access(TEXT),
  context.my_circle_access_any(TEXT),
  context.my_circle_role(TEXT),
  context.my_circle_member_exists(TEXT),
  context.my_item_access(UUID),
  context.my_item_access_name(UUID),
  context.my_item_from_version(UUID),
  context.my_secret_from_version(UUID),
  context.my_item_added_at(UUID),
  context.item_current_space(UUID),
  context.my_circles()
TO t_alice, t_bob, t_kid_novault;

-- Only parents get vault access (t_kid_novault has NO USAGE on vault)
GRANT USAGE ON SCHEMA vault TO t_alice, t_bob;
GRANT SELECT, INSERT, UPDATE ON vault.secrets, vault.files TO t_alice, t_bob;
GRANT SELECT ON vault.active_files, vault.secret_versions TO t_alice, t_bob;
GRANT EXECUTE ON FUNCTION vault.log_secret_read(UUID, INTEGER, TEXT, TEXT[]) TO t_alice, t_bob;

DO $$
DECLARE
  v_alice_id   UUID;
  v_fam_id     UUID;
  v_parents_id UUID;
  v_spaces     TEXT[];
  v_vault      BOOLEAN;
  v_cnt        INTEGER;
  v_blocked    BOOLEAN;
BEGIN
  -- 0. Alice creates two SQL-managed circles (ZERO superuser DDL!): t_family and t_parents
  SET LOCAL ROLE t_alice;

  INSERT INTO context.circles (name, description, auto_co_own)
  VALUES ('t_family', 'Test family circle', FALSE);
  INSERT INTO context.circle_members (circle, member, role)
  VALUES ('t_family', 't_bob', 'owner'), ('t_family', 't_kid_novault', 'write');

  INSERT INTO context.circles (name, description, auto_co_own)
  VALUES ('t_parents', 'Test parents circle', TRUE);
  INSERT INTO context.circle_members (circle, member, role)
  VALUES ('t_parents', 't_bob', 'owner');

  -- 1. Verify whoami() per role
  SELECT allowed_spaces, can_access_vault INTO v_spaces, v_vault FROM context.whoami();
  IF v_spaces <> ARRAY['t_alice', 't_family', 't_parents'] OR NOT v_vault THEN
    RAISE EXCEPTION 'FAIL: unexpected whoami for t_alice: spaces=% vault=%', v_spaces, v_vault;
  END IF;

  -- Unknown space must be blocked by RLS
  v_blocked := FALSE;
  BEGIN
    INSERT INTO context.items (space, title) VALUES ('nonexistent_space', 'Nope');
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: insert into unknown space succeeded'; END IF;

  -- Alice creates items in t_alice (personal), t_family, and t_parents (zero-DDL circles!)
  INSERT INTO context.items (space, tags, title, body)
  VALUES ('t_alice', ARRAY['personal'], 'Alice Private', 'Secret diary entry')
  RETURNING id INTO v_alice_id;

  INSERT INTO vault.secrets (item_id, data)
  VALUES (v_alice_id, '{"pin":"1234"}'::jsonb);

  INSERT INTO vault.files (item_id, filename, mime_type, data)
  VALUES (v_alice_id, 'alice.txt', 'text/plain', convert_to('private bytes', 'UTF8'));

  INSERT INTO context.items (space, tags, title, body)
  VALUES ('t_family', ARRAY['shared'], 'Family WiFi', 'Guest network details')
  RETURNING id INTO v_fam_id;

  INSERT INTO vault.secrets (item_id, data)
  VALUES (v_fam_id, '{"wifi_pass":"family-secret"}'::jsonb);

  INSERT INTO context.items (space, tags, title, body)
  VALUES ('t_parents', ARRAY['tax'], 'Parents 2025 Taxes', 'Joint filing details')
  RETURNING id INTO v_parents_id;

  -- 2. Bob sees t_family + t_parents + family vault, NOT t_alice (items, vault, audit, search)
  RESET ROLE;
  SET LOCAL ROLE t_bob;

  SELECT count(*) INTO v_cnt FROM context.items WHERE id = v_alice_id;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: bob saw alice item'; END IF;

  SELECT count(*) INTO v_cnt FROM vault.secrets WHERE item_id = v_alice_id;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: bob saw alice vault secret'; END IF;

  SELECT count(*) INTO v_cnt FROM vault.secret_versions WHERE item_id = v_alice_id;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: bob saw alice vault.secret_versions row'; END IF;

  SELECT count(*) INTO v_cnt FROM vault.files WHERE item_id = v_alice_id;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: bob saw alice vault file'; END IF;

  SELECT count(*) INTO v_cnt FROM vault.active_files WHERE item_id = v_alice_id;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: bob saw alice vault.active_files row'; END IF;

  SELECT count(*) INTO v_cnt FROM context.audit_log WHERE item_id = v_alice_id;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: bob saw alice audit_log'; END IF;

  SELECT count(*) INTO v_cnt FROM context.search('diary', p_space => 't_alice');
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: bob search leaked alice item'; END IF;

  SELECT count(*) INTO v_cnt FROM context.items WHERE id IN (v_fam_id, v_parents_id);
  IF v_cnt <> 2 THEN RAISE EXCEPTION 'FAIL: bob should see both t_family and t_parents items'; END IF;

  SELECT count(*) INTO v_cnt FROM vault.secrets WHERE item_id = v_fam_id;
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: bob should see shared family vault secret'; END IF;

  SELECT count(*) INTO v_cnt FROM vault.secret_versions WHERE item_id = v_fam_id;
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: bob should see shared family vault.secret_versions row'; END IF;

  -- Bob cannot insert into alice's personal namespace
  v_blocked := FALSE;
  BEGIN
    INSERT INTO context.items (space, title) VALUES ('t_alice', 'Unauthorized');
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: bob inserted into t_alice'; END IF;

  -- 3. Kid without vault access sees t_family + personal t_kid_novault ONLY (NOT t_parents, NOT t_alice, NOT vault audit rows!)
  RESET ROLE;
  SET LOCAL ROLE t_kid_novault;

  SELECT allowed_spaces, can_access_vault INTO v_spaces, v_vault FROM context.whoami();
  IF v_spaces <> ARRAY['t_family', 't_kid_novault'] OR v_vault THEN
    RAISE EXCEPTION 'FAIL: unexpected whoami for t_kid_novault: spaces=% vault=%', v_spaces, v_vault;
  END IF;

  SELECT count(*) INTO v_cnt FROM context.items WHERE id = v_fam_id;
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: kid should see t_family item'; END IF;

  SELECT count(*) INTO v_cnt FROM context.items WHERE id IN (v_alice_id, v_parents_id);
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: kid saw t_alice or t_parents item'; END IF;

  SELECT count(*) INTO v_cnt FROM context.audit_log WHERE item_id = v_fam_id AND table_name LIKE 'vault.%';
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: non-vault role saw vault audit_log entries'; END IF;

  v_blocked := FALSE;
  BEGIN
    PERFORM count(*) FROM vault.secret_versions;
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: non-vault role accessed vault.secret_versions'; END IF;

  v_blocked := FALSE;
  BEGIN
    PERFORM vault.log_secret_read(v_fam_id, 1, 't_family', ARRAY['wifi_pass']);
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: non-vault role executed vault.log_secret_read'; END IF;

  RAISE NOTICE 'PASS: 01_rls_and_isolation.sql';
END $$;

ROLLBACK;

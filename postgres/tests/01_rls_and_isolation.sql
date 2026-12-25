-- SQL Test Suite 01: RLS, Circle & Personal Isolation, Vault Capability Roles, and Zero-DDL Circles

BEGIN;

INSERT INTO context.users (username) VALUES ('t_alice'), ('t_bob'), ('t_kid_novault');

DO $$
DECLARE
  v_alice_uid  UUID := context.resolve_user_id('t_alice');
  v_bob_uid    UUID := context.resolve_user_id('t_bob');
  v_kid_uid    UUID := context.resolve_user_id('t_kid_novault');
  v_alice_id   UUID;
  v_bob_id     UUID;
  v_fam_id     UUID;
  v_parents_id UUID;
  v_who_uid    UUID;
  v_who_name   TEXT;
  v_spaces     TEXT[];
  v_scopes     TEXT[];
  v_cnt        INTEGER;
  v_blocked    BOOLEAN;
BEGIN
  -- 0. Alice (vault-enabled session) creates two SQL-managed circles (ZERO superuser DDL!): t_family and t_parents
  SET LOCAL ROLE myctx_vault;
  PERFORM pg_catalog.set_config('myctx.user_id', v_alice_uid::text, true);
  PERFORM pg_catalog.set_config('myctx.scopes', 'console:full', true);

  INSERT INTO context.circles (name, description, auto_co_own)
  VALUES ('t_family', 'Test family circle', FALSE);
  INSERT INTO context.circle_members (circle, user_id, role)
  VALUES ('t_family', v_bob_uid, 'owner'), ('t_family', v_kid_uid, 'write');

  INSERT INTO context.circles (name, description, auto_co_own)
  VALUES ('t_parents', 'Test parents circle', TRUE);
  INSERT INTO context.circle_members (circle, user_id, role)
  VALUES ('t_parents', v_bob_uid, 'owner');

  -- 1. Verify whoami() per user
  SELECT user_id, username, allowed_spaces, active_scopes
  INTO v_who_uid, v_who_name, v_spaces, v_scopes
  FROM context.whoami();
  IF v_who_uid <> v_alice_uid OR v_who_name <> 't_alice' OR v_spaces <> ARRAY['t_alice', 't_family', 't_parents'] OR v_scopes <> ARRAY['console:full'] THEN
    RAISE EXCEPTION 'FAIL: unexpected whoami for t_alice: uid=% name=% spaces=% scopes=%', v_who_uid, v_who_name, v_spaces, v_scopes;
  END IF;

  -- Unknown space must be blocked by RLS
  v_blocked := FALSE;
  BEGIN
    INSERT INTO context.documents (space, title) VALUES ('nonexistent_space', 'Nope');
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: insert into unknown space succeeded'; END IF;

  -- Alice creates documents in t_alice (personal), t_family, and t_parents (zero-DDL circles!)
  INSERT INTO context.documents (space, tags, title, body)
  VALUES ('t_alice', ARRAY['personal'], 'Alice Private', 'Secret diary entry')
  RETURNING id INTO v_alice_id;

  INSERT INTO vault.secrets (document_id, data)
  VALUES (v_alice_id, '{"pin":"v1:0000000000000000:1234"}'::jsonb);

  INSERT INTO vault.files (document_id, filename, mime_type, data)
  VALUES (v_alice_id, 'alice.txt', 'text/plain', convert_to('private bytes', 'UTF8'));

  INSERT INTO context.documents (space, tags, title, body)
  VALUES ('t_family', ARRAY['shared'], 'Family WiFi', 'Guest network details')
  RETURNING id INTO v_fam_id;

  INSERT INTO vault.secrets (document_id, data)
  VALUES (v_fam_id, '{"wifi_pass":"v1:0000000000000000:family-secret"}'::jsonb);

  INSERT INTO context.documents (space, tags, title, body)
  VALUES ('t_parents', ARRAY['tax'], 'Parents 2025 Taxes', 'Joint filing details')
  RETURNING id INTO v_parents_id;

  -- 2. Bob (vault-enabled) sees t_family + t_parents + family vault, NOT t_alice (documents, vault, audit, search)
  RESET ROLE;
  SET LOCAL ROLE myctx_vault;
  PERFORM pg_catalog.set_config('myctx.user_id', v_bob_uid::text, true);

  SELECT count(*) INTO v_cnt FROM context.documents WHERE id = v_alice_id;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: bob saw alice document'; END IF;

  SELECT count(*) INTO v_cnt FROM vault.secrets WHERE document_id = v_alice_id;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: bob saw alice vault secret'; END IF;

  SELECT count(*) INTO v_cnt FROM vault.secret_versions WHERE document_id = v_alice_id;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: bob saw alice vault.secret_versions row'; END IF;

  SELECT count(*) INTO v_cnt FROM vault.files WHERE document_id = v_alice_id;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: bob saw alice vault file'; END IF;

  SELECT count(*) INTO v_cnt FROM vault.active_files WHERE document_id = v_alice_id;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: bob saw alice vault.active_files row'; END IF;

  SELECT count(*) INTO v_cnt FROM context.audit_log WHERE document_id = v_alice_id;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: bob saw alice audit_log'; END IF;

  SELECT count(*) INTO v_cnt FROM context.search('diary', p_space => 't_alice');
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: bob search leaked alice document'; END IF;

  SELECT count(*) INTO v_cnt FROM context.documents WHERE id IN (v_fam_id, v_parents_id);
  IF v_cnt <> 2 THEN RAISE EXCEPTION 'FAIL: bob should see both t_family and t_parents documents'; END IF;

  SELECT count(*) INTO v_cnt FROM vault.secrets WHERE document_id = v_fam_id;
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: bob should see shared family vault secret'; END IF;

  SELECT count(*) INTO v_cnt FROM vault.secret_versions WHERE document_id = v_fam_id;
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: bob should see shared family vault.secret_versions row'; END IF;

  -- Bob cannot insert into alice's personal namespace
  v_blocked := FALSE;
  BEGIN
    INSERT INTO context.documents (space, title) VALUES ('t_alice', 'Unauthorized');
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: bob inserted into t_alice'; END IF;

  UPDATE context.documents SET body = 'Updated guest network' WHERE id = v_fam_id;
  IF NOT EXISTS (
    SELECT FROM context.recent_changes
    WHERE document_id = v_fam_id AND table_name = 'context.documents' AND action = 'UPDATE' AND changed_by = 't_bob'
  ) THEN
    RAISE EXCEPTION 'FAIL: shared edit was not attributed to bob';
  END IF;
  IF EXISTS (
    SELECT FROM context.audit_log WHERE document_id = v_fam_id
      AND (old_data::text LIKE '%family-secret%' OR new_data::text LIKE '%family-secret%')
  ) THEN
    RAISE EXCEPTION 'FAIL: shared audit history exposed the vault secret';
  END IF;

  INSERT INTO context.documents (space, title) VALUES ('t_bob', 'Bob Private') RETURNING id INTO v_bob_id;
  PERFORM pg_catalog.set_config('myctx.user_id', v_alice_uid::text, true);
  IF EXISTS (SELECT FROM context.documents WHERE id = v_bob_id)
     OR EXISTS (SELECT FROM context.audit_log WHERE document_id = v_bob_id) THEN
    RAISE EXCEPTION 'FAIL: alice saw bob personal document or its audit history';
  END IF;

  -- 3. Kid without vault role/scopes (myctx_user + context:read,context:write) sees t_family + personal t_kid_novault ONLY
  RESET ROLE;
  SET LOCAL ROLE myctx_user;
  PERFORM pg_catalog.set_config('myctx.user_id', v_kid_uid::text, true);
  PERFORM pg_catalog.set_config('myctx.scopes', 'context:read,context:write', true);

  SELECT user_id, username, allowed_spaces, active_scopes
  INTO v_who_uid, v_who_name, v_spaces, v_scopes
  FROM context.whoami();
  IF v_who_uid <> v_kid_uid OR v_who_name <> 't_kid_novault' OR v_spaces <> ARRAY['t_family', 't_kid_novault'] OR v_scopes <> ARRAY['context:read', 'context:write'] THEN
    RAISE EXCEPTION 'FAIL: unexpected whoami for t_kid_novault: uid=% name=% spaces=% scopes=%', v_who_uid, v_who_name, v_spaces, v_scopes;
  END IF;

  SELECT count(*) INTO v_cnt FROM context.documents WHERE id = v_fam_id;
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: kid should see t_family document'; END IF;

  SELECT count(*) INTO v_cnt FROM context.documents WHERE id IN (v_alice_id, v_parents_id);
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: kid saw t_alice or t_parents document'; END IF;

  SELECT count(*) INTO v_cnt FROM context.audit_log WHERE document_id = v_fam_id AND table_name LIKE 'vault.%';
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: non-vault user saw vault audit_log entries'; END IF;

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

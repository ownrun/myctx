-- SQL Test Suite 01: RLS, Circle & Personal Isolation, Vault Capability Roles, and Zero-DDL Circles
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

-- Seed SQL-managed users
INSERT INTO context.users (username, display_name, enabled)
VALUES
  ('t_alice',       'Alice', TRUE),
  ('t_bob',         'Bob',   TRUE),
  ('t_kid_novault', 'Kid',   TRUE);

DO $$
DECLARE
  v_alice_uid  UUID := context.resolve_user_id('t_alice');
  v_bob_uid    UUID := context.resolve_user_id('t_bob');
  v_kid_uid    UUID := context.resolve_user_id('t_kid_novault');
  v_alice_id   UUID;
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
  SET LOCAL ROLE lifecontext_vault;
  PERFORM pg_catalog.set_config('lifecontext.user_id', v_alice_uid::text, true);
  PERFORM pg_catalog.set_config('lifecontext.scopes', 'console:full', true);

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

  -- 2. Bob (vault-enabled) sees t_family + t_parents + family vault, NOT t_alice (items, vault, audit, search)
  RESET ROLE;
  SET LOCAL ROLE lifecontext_vault;
  PERFORM pg_catalog.set_config('lifecontext.user_id', v_bob_uid::text, true);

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

  -- 3. Kid without vault role/scopes (lifecontext_user + context:read,context:write) sees t_family + personal t_kid_novault ONLY
  RESET ROLE;
  SET LOCAL ROLE lifecontext_user;
  PERFORM pg_catalog.set_config('lifecontext.user_id', v_kid_uid::text, true);
  PERFORM pg_catalog.set_config('lifecontext.scopes', 'context:read,context:write', true);

  SELECT user_id, username, allowed_spaces, active_scopes
  INTO v_who_uid, v_who_name, v_spaces, v_scopes
  FROM context.whoami();
  IF v_who_uid <> v_kid_uid OR v_who_name <> 't_kid_novault' OR v_spaces <> ARRAY['t_family', 't_kid_novault'] OR v_scopes <> ARRAY['context:read', 'context:write'] THEN
    RAISE EXCEPTION 'FAIL: unexpected whoami for t_kid_novault: uid=% name=% spaces=% scopes=%', v_who_uid, v_who_name, v_spaces, v_scopes;
  END IF;

  SELECT count(*) INTO v_cnt FROM context.items WHERE id = v_fam_id;
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: kid should see t_family item'; END IF;

  SELECT count(*) INTO v_cnt FROM context.items WHERE id IN (v_alice_id, v_parents_id);
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: kid saw t_alice or t_parents item'; END IF;

  SELECT count(*) INTO v_cnt FROM context.audit_log WHERE item_id = v_fam_id AND table_name LIKE 'vault.%';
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

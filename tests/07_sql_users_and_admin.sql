-- SQL Test Suite 07: RFC 0003 SQL-Managed Users (UUIDv7 Internal Identity),
-- Fail-Closed Empty/Invalid GUC, context.user_directory, Vault Belt-and-Suspenders,
-- Iron Admin Rules, Immutable user_id, Username Rename + Space Sync + AAD Preservation,
-- Bidirectional users <-> circles Collision Guard, Invite Lifecycle, Legacy Issuer Binding,
-- and mcp.provision_oidc_user JIT Provisioning.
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

-- Seed initial test users as owner/superuser
INSERT INTO context.users (username, display_name, can_access_vault, is_admin, enabled)
VALUES
  ('u7_admin1',  'Admin One', TRUE,  TRUE,  TRUE),
  ('u7_admin2',  'Admin Two', TRUE,  TRUE,  TRUE),
  ('u7_member',  'Member',    FALSE, FALSE, TRUE),
  ('u7_vaulted', 'Vaulted',   TRUE,  FALSE, TRUE);

DO $$
DECLARE
  v_admin1_uid       UUID := context.resolve_user_id('u7_admin1');
  v_admin2_uid       UUID := context.resolve_user_id('u7_admin2');
  v_member_uid       UUID := context.resolve_user_id('u7_member');
  v_vaulted_uid      UUID := context.resolve_user_id('u7_vaulted');
  v_newbie_uid       UUID;
  v_admin_new_uid    UUID;
  v_novault_adm_uid  UUID;
  v_rename_uid       UUID;
  v_rename_item_id   UUID;
  v_rename_src_id    UUID;
  v_rename_triage    TEXT;
  v_item_id          UUID;
  v_inv_id           UUID;
  v_inv_id_2         UUID;
  v_inv_id_3         UUID;
  v_tok_1            BYTEA := sha256('u7-invite-token-1'::bytea);
  v_tok_2            BYTEA := sha256('u7-invite-token-2'::bytea);
  v_tok_3            BYTEA := sha256('u7-invite-token-3'::bytea);
  v_tok_conflict     BYTEA := sha256('u7-invite-conflict'::bytea);
  v_tok_reinvite     BYTEA := sha256('u7-invite-reinvite'::bytea);
  v_tok_expired      BYTEA := sha256('u7-invite-expired'::bytea);
  v_tok_revoke       BYTEA := sha256('u7-invite-revoke'::bytea);
  v_tok_disabled_c   BYTEA := sha256('u7-invite-disabled-creator'::bytea);
  v_user_row         context.users;
  v_who_uid          UUID;
  v_who_user         TEXT;
  v_who_spaces       TEXT[];
  v_who_vault        BOOLEAN;
  v_cnt              INTEGER;
  v_big_cnt          BIGINT;
  v_bool             BOOLEAN;
  v_text             TEXT;
  v_cols             TEXT[];
  v_sqlstate         TEXT;
  v_detail           TEXT;
  v_blocked          BOOLEAN;
  v_tva              TIMESTAMPTZ;
  v_tva_2            TIMESTAMPTZ;
  v_email            TEXT;
  v_last_login       TIMESTAMPTZ;
  v_redeem_uid       UUID;
  v_redeem_user      TEXT;
  v_redeem_vault     BOOLEAN;
  v_redeem_admin     BOOLEAN;
  v_prov_uid         UUID;
  v_prov_uid_2       UUID;
  v_prov_user        TEXT;
  v_prov_display     TEXT;
  v_prov_vault       BOOLEAN;
  v_prov_admin       BOOLEAN;
  v_prov_enabled     BOOLEAN;
  v_prov_created     BOOLEAN;
  v_user_cnt_pre     INTEGER;
  v_user_cnt_post    INTEGER;
  v_vault_item_c     UUID;
  v_family_id        UUID := uuidv7();
BEGIN
  -- Verify context.users.tokens_valid_after defaults to '-infinity' (NOT NULL)
  SELECT tokens_valid_after INTO v_tva FROM context.users WHERE id = v_admin1_uid;
  IF v_tva <> '-infinity'::TIMESTAMPTZ THEN
    RAISE EXCEPTION 'FAIL: default tokens_valid_after expected -infinity, got %', v_tva;
  END IF;

  -- Seed one private item + secret + file as u7_admin1 so empty/invalid-GUC probes prove non-empty tables return 0 rows
  SET LOCAL ROLE lifecontext_vault;
  PERFORM pg_catalog.set_config('lifecontext.user_id', v_admin1_uid::text, true);
  PERFORM pg_catalog.set_config('lifecontext.actor', 'suite-07', true);

  INSERT INTO context.circles (name, description, auto_co_own)
  VALUES ('u7_circle_a', 'Circle A owned by admin1', FALSE),
         ('u7_circle_b', 'Circle B owned by admin1', FALSE),
         ('u7_archived', 'Archived circle', FALSE);
  UPDATE context.circles SET archived_at = now() WHERE name = 'u7_archived';

  INSERT INTO context.items (space, title, body, tags)
  VALUES ('u7_admin1', 'Admin1 Vaulted Doc', 'Sensitive doc', ARRAY['admin'])
  RETURNING id INTO v_item_id;

  INSERT INTO vault.secrets (item_id, data)
  VALUES (v_item_id, '{"code":"SECRET-777"}'::jsonb);

  INSERT INTO vault.files (item_id, filename, mime_type, data)
  VALUES (v_item_id, 'secret.pdf', 'application/pdf', decode('255044462d312e34', 'hex'));

  -- Share item with u7_member (can_access_vault = FALSE) so we can test belt-and-suspenders vault RLS
  INSERT INTO context.item_members (item_id, user_id, role)
  VALUES (v_item_id, v_member_uid, 'owner');

  -- Also have u7_member create a private circle u7_member_circle (admin1 does NOT own it!)
  RESET ROLE;
  SET LOCAL ROLE lifecontext_user;
  PERFORM pg_catalog.set_config('lifecontext.user_id', v_member_uid::text, true);
  INSERT INTO context.circles (name, description) VALUES ('u7_member_circle', 'Owned by member only');

  -- Verify context.user_directory works for active user and exposes ONLY non-privileged columns
  SELECT ARRAY_AGG(column_name::text ORDER BY ordinal_position)
  INTO v_cols
  FROM information_schema.columns
  WHERE table_schema = 'context' AND table_name = 'user_directory';
  IF v_cols <> ARRAY['id', 'username', 'display_name', 'enabled'] THEN
    RAISE EXCEPTION 'FAIL: context.user_directory columns mismatch: %', v_cols;
  END IF;

  SELECT count(*) INTO v_cnt FROM context.user_directory WHERE id = v_admin1_uid AND username = 'u7_admin1';
  IF v_cnt <> 1 THEN
    RAISE EXCEPTION 'FAIL: active user could not read context.user_directory';
  END IF;

  -- ==========================================================================
  -- 1. Empty, Invalid & Non-Existent lifecontext.user_id GUC Fail-Closed RLS
  -- ==========================================================================
  FOREACH v_text IN ARRAY ARRAY['', '   ', 'not-a-valid-uuid', 'u7_admin1'] LOOP
    RESET ROLE;
    PERFORM pg_catalog.set_config('lifecontext.user_id', v_text, true);
    SET LOCAL ROLE lifecontext_user;

    IF context.acting_user_id() IS NOT NULL THEN
      RAISE EXCEPTION 'FAIL: acting_user_id() should be NULL for GUC %, got %', v_text, context.acting_user_id();
    END IF;
    IF context.acting_user() IS NOT NULL THEN
      RAISE EXCEPTION 'FAIL: acting_user() should be NULL for GUC %, got %', v_text, context.acting_user();
    END IF;

    SELECT user_id, username, allowed_spaces, can_access_vault
    INTO v_who_uid, v_who_user, v_who_spaces, v_who_vault
    FROM context.whoami();
    IF v_who_uid IS NOT NULL OR v_who_user IS NOT NULL OR v_who_spaces <> '{}'::TEXT[] OR v_who_vault THEN
      RAISE EXCEPTION 'FAIL: invalid-GUC (%) whoami() unexpected: uid=% user=% spaces=% vault=%',
        v_text, v_who_uid, v_who_user, v_who_spaces, v_who_vault;
    END IF;

    SELECT count(*) INTO v_cnt FROM context.items;
    IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: invalid-GUC (%) saw % context.items', v_text, v_cnt; END IF;
    SELECT count(*) INTO v_cnt FROM context.circles;
    IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: invalid-GUC (%) saw % context.circles', v_text, v_cnt; END IF;
    SELECT count(*) INTO v_cnt FROM context.audit_log;
    IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: invalid-GUC (%) saw % context.audit_log', v_text, v_cnt; END IF;
    SELECT count(*) INTO v_cnt FROM context.user_directory;
    IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: invalid-GUC (%) saw % context.user_directory rows', v_text, v_cnt; END IF;

    -- Writes fail closed with 42501
    v_blocked := FALSE;
    BEGIN
      INSERT INTO context.circles (name) VALUES ('__lc_probe_empty_guc');
    EXCEPTION WHEN insufficient_privilege THEN
      v_blocked := TRUE;
    END;
    IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: invalid-GUC (%) INSERT into context.circles succeeded', v_text; END IF;

    v_blocked := FALSE;
    BEGIN
      INSERT INTO context.items (space, title) VALUES ('u7_admin1', 'Sneaky invalid GUC');
    EXCEPTION WHEN insufficient_privilege THEN
      v_blocked := TRUE;
    END;
    IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: invalid-GUC (%) INSERT into context.items succeeded', v_text; END IF;

    -- Repeat under lifecontext_vault
    RESET ROLE;
    SET LOCAL ROLE lifecontext_vault;
    IF context.my_can_access_vault() THEN
      RAISE EXCEPTION 'FAIL: invalid-GUC (%) my_can_access_vault() returned TRUE', v_text;
    END IF;
    SELECT count(*) INTO v_cnt FROM vault.secrets;
    IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: invalid-GUC (%) saw % vault.secrets', v_text, v_cnt; END IF;
    SELECT count(*) INTO v_cnt FROM vault.files;
    IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: invalid-GUC (%) saw % vault.files', v_text, v_cnt; END IF;
    SELECT count(*) INTO v_cnt FROM vault.secret_versions;
    IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: invalid-GUC (%) saw % vault.secret_versions', v_text, v_cnt; END IF;
  END LOOP;

  -- Non-existent valid UUID GUC fails closed across reads & writes (42501/user_disabled)
  RESET ROLE;
  SET LOCAL ROLE lifecontext_user;
  PERFORM pg_catalog.set_config('lifecontext.user_id', '00000000-0000-7000-8000-000000000000', true);

  IF context.acting_user() IS NOT NULL THEN
    RAISE EXCEPTION 'FAIL: nonexistent UUID returned non-null acting_user()';
  END IF;
  SELECT count(*) INTO v_cnt FROM context.user_directory;
  IF v_cnt <> 0 THEN
    RAISE EXCEPTION 'FAIL: nonexistent UUID saw % context.user_directory rows', v_cnt;
  END IF;

  v_sqlstate := NULL; v_detail := NULL;
  BEGIN
    INSERT INTO context.items (space, title) VALUES ('u7_ghost_nonexistent', 'Orphan attempt');
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS v_sqlstate = RETURNED_SQLSTATE, v_detail = PG_EXCEPTION_DETAIL;
  END;
  IF v_sqlstate <> '42501' OR v_detail <> 'user_disabled' THEN
    RAISE EXCEPTION 'FAIL: nonexistent UUID INSERT expected 42501/user_disabled, got %/%', v_sqlstate, v_detail;
  END IF;
  PERFORM pg_catalog.set_config('lifecontext.user_id', '', true);

  -- ==========================================================================
  -- 2. lifecontext_mcp Firewall: ZERO USAGE on context/vault + SELECT ONLY on mcp.users_ro
  -- ==========================================================================
  RESET ROLE;
  IF pg_catalog.has_function_privilege('lifecontext_mcp', 'context.search(TEXT, TEXT, TEXT[], BOOLEAN, INTEGER)', 'EXECUTE') THEN
    RAISE EXCEPTION 'FAIL: lifecontext_mcp has EXECUTE on context.search';
  END IF;

  SET LOCAL SESSION AUTHORIZATION lifecontext_mcp;

  IF pg_catalog.has_schema_privilege(current_user, 'context', 'USAGE') THEN
    RAISE EXCEPTION 'FAIL: lifecontext_mcp has USAGE on schema context';
  END IF;
  IF pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE') THEN
    RAISE EXCEPTION 'FAIL: lifecontext_mcp has USAGE on schema vault';
  END IF;

  v_blocked := FALSE;
  BEGIN
    PERFORM * FROM context.search('admin');
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: lifecontext_mcp executed context.search without schema USAGE';
  END IF;
  IF pg_catalog.has_table_privilege(current_user, 'mcp.users_ro', 'INSERT')
     OR pg_catalog.has_table_privilege(current_user, 'mcp.users_ro', 'UPDATE')
     OR pg_catalog.has_table_privilege(current_user, 'mcp.users_ro', 'DELETE')
     OR NOT pg_catalog.has_table_privilege(current_user, 'mcp.users_ro', 'SELECT') THEN
    RAISE EXCEPTION 'FAIL: lifecontext_mcp must have SELECT ONLY on mcp.users_ro';
  END IF;

  SELECT count(*) INTO v_cnt
  FROM mcp.users_ro
  WHERE user_id = v_admin1_uid AND username = 'u7_admin1' AND is_admin AND enabled;
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: lifecontext_mcp could not read u7_admin1 from mcp.users_ro'; END IF;

  -- ==========================================================================
  -- 3. Vault Defense-in-Depth: Schema Layer (lifecontext_user) + RLS Layer (can_access_vault = FALSE)
  -- ==========================================================================
  RESET SESSION AUTHORIZATION;
  SET LOCAL ROLE lifecontext_user;
  PERFORM pg_catalog.set_config('lifecontext.user_id', v_member_uid::text, true);

  -- Layer 1: plan-time 42501 on vault.* for lifecontext_user
  IF pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE') THEN
    RAISE EXCEPTION 'FAIL: lifecontext_user has USAGE on vault';
  END IF;
  v_blocked := FALSE;
  BEGIN
    PERFORM count(*) FROM vault.secrets;
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: lifecontext_user read vault.secrets'; END IF;

  -- Vault space move guard blocks non-vault co-owner from moving item with vault attachments (42501/vault_access_denied)
  v_sqlstate := NULL; v_detail := NULL;
  BEGIN
    UPDATE context.items SET space = 'u7_member' WHERE id = v_item_id;
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS v_sqlstate = RETURNED_SQLSTATE, v_detail = PG_EXCEPTION_DETAIL;
  END;
  IF v_sqlstate <> '42501' OR v_detail <> 'vault_access_denied' THEN
    RAISE EXCEPTION 'FAIL: non-vault space move expected 42501/vault_access_denied, got %/%', v_sqlstate, v_detail;
  END IF;

  -- Non-vault circle owner removing a member who owns a vaulted item in that circle MUST SUCCEED
  -- (nested trigger space sync runs at pg_trigger_depth() >= 2 and never expands vault access).
  INSERT INTO context.circle_members (circle, user_id, role)
  VALUES ('u7_member_circle', v_vaulted_uid, 'write');

  RESET ROLE;
  SET LOCAL ROLE lifecontext_vault;
  PERFORM pg_catalog.set_config('lifecontext.user_id', v_vaulted_uid::text, true);
  INSERT INTO context.items (space, title, body)
  VALUES ('u7_member_circle', 'Vaulted Circle Doc', 'Owned by vaulted user')
  RETURNING id INTO v_vault_item_c;
  INSERT INTO vault.secrets (item_id, data)
  VALUES (v_vault_item_c, '{"pin":"9999"}'::jsonb);

  RESET ROLE;
  SET LOCAL ROLE lifecontext_user;
  PERFORM pg_catalog.set_config('lifecontext.user_id', v_member_uid::text, true);
  DELETE FROM context.circle_members
  WHERE circle = 'u7_member_circle' AND user_id = v_vaulted_uid;

  RESET ROLE;
  SELECT space INTO v_text FROM context.items WHERE id = v_vault_item_c;
  IF v_text <> 'u7_vaulted' THEN
    RAISE EXCEPTION 'FAIL: detached vaulted circle item expected space=u7_vaulted, got %', v_text;
  END IF;
  SET LOCAL ROLE lifecontext_user;
  PERFORM pg_catalog.set_config('lifecontext.user_id', v_member_uid::text, true);

  -- Layer 2: Belt-and-suspenders RLS even if lifecontext_vault role is accidentally used for can_access_vault = FALSE user!
  RESET ROLE;
  SET LOCAL ROLE lifecontext_vault;
  PERFORM pg_catalog.set_config('lifecontext.user_id', v_member_uid::text, true);

  IF context.my_can_access_vault() THEN
    RAISE EXCEPTION 'FAIL: u7_member has my_can_access_vault() = TRUE';
  END IF;
  SELECT count(*) INTO v_cnt FROM vault.secrets WHERE item_id = v_item_id;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: belt-and-suspenders RLS leaked vault.secrets to can_access_vault=FALSE user'; END IF;
  SELECT count(*) INTO v_cnt FROM vault.files WHERE item_id = v_item_id;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: belt-and-suspenders RLS leaked vault.files to can_access_vault=FALSE user'; END IF;
  SELECT count(*) INTO v_cnt FROM vault.secret_versions WHERE item_id = v_item_id;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: belt-and-suspenders RLS leaked vault.secret_versions to can_access_vault=FALSE user'; END IF;

  v_blocked := FALSE;
  BEGIN
    PERFORM vault.log_secret_read(v_item_id, 1, 'u7_admin1', ARRAY['code']);
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: can_access_vault=FALSE user called vault.log_secret_read'; END IF;

  -- ==========================================================================
  -- 4. Iron Admin Rules, Immutable user_id & Audit Trail
  -- ==========================================================================
  -- 4a. Non-admin blocked on admin RPCs (42501 admin_access_required)
  RESET ROLE;
  SET LOCAL ROLE lifecontext_user;
  PERFORM pg_catalog.set_config('lifecontext.user_id', v_member_uid::text, true);

  v_sqlstate := NULL; v_detail := NULL;
  BEGIN
    PERFORM * FROM context.admin_list_users();
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS v_sqlstate = RETURNED_SQLSTATE, v_detail = PG_EXCEPTION_DETAIL;
  END;
  IF v_sqlstate <> '42501' OR v_detail <> 'admin_access_required' THEN
    RAISE EXCEPTION 'FAIL: non-admin admin_list_users expected 42501/admin_access_required, got %/%', v_sqlstate, v_detail;
  END IF;

  v_sqlstate := NULL; v_detail := NULL;
  BEGIN
    PERFORM context.admin_create_user('u7_sneaky', 'Sneaky', FALSE, FALSE);
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS v_sqlstate = RETURNED_SQLSTATE, v_detail = PG_EXCEPTION_DETAIL;
  END;
  IF v_sqlstate <> '42501' OR v_detail <> 'admin_access_required' THEN
    RAISE EXCEPTION 'FAIL: non-admin admin_create_user expected 42501/admin_access_required, got %/%', v_sqlstate, v_detail;
  END IF;

  -- 4b. Admin creates a new user u7_newbie (enabled = TRUE, 0 identities) + audit_log recorded
  RESET ROLE;
  SET LOCAL ROLE lifecontext_vault;
  PERFORM pg_catalog.set_config('lifecontext.user_id', v_admin1_uid::text, true);
  PERFORM pg_catalog.set_config('lifecontext.reason', 'onboard newbie', true);

  SELECT * INTO v_user_row FROM context.admin_create_user('  U7_Newbie  ', '  New Kid  ', FALSE, FALSE);
  v_newbie_uid := v_user_row.id;
  IF v_newbie_uid IS NULL
     OR v_user_row.username <> 'u7_newbie'
     OR v_user_row.display_name <> 'New Kid'
     OR NOT v_user_row.enabled
     OR v_user_row.is_admin
     OR v_user_row.tokens_valid_after <> '-infinity'::TIMESTAMPTZ THEN
    RAISE EXCEPTION 'FAIL: admin_create_user returned unexpected row: %', v_user_row;
  END IF;

  SELECT count(*) INTO v_cnt FROM context.audit_log
  WHERE table_name = 'context.users'
    AND action = 'INSERT'
    AND space = 'u7_newbie'
    AND new_data->>'user_id' = v_newbie_uid::text
    AND changed_by = 'u7_admin1';
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: admin_create_user did not write audit_log row'; END IF;

  SELECT item_title INTO v_text FROM context.recent_changes
  WHERE table_name = 'context.users' AND space = 'u7_newbie' LIMIT 1;
  IF v_text <> 'user:u7_newbie' THEN
    RAISE EXCEPTION 'FAIL: recent_changes item_title expected user:u7_newbie, got %', v_text;
  END IF;

  -- Verify user_exists() and resolve_user_id() work without direct table access on context.users
  IF NOT context.user_exists('u7_newbie') OR context.user_exists('u7_does_not_exist') THEN
    RAISE EXCEPTION 'FAIL: context.user_exists() mismatch';
  END IF;
  IF context.resolve_user_id('  U7_Newbie  ') <> v_newbie_uid OR context.resolve_user_id('u7_does_not_exist') IS NOT NULL THEN
    RAISE EXCEPTION 'FAIL: context.resolve_user_id() mismatch';
  END IF;

  -- Verify non-admin member CANNOT see u7_newbie's context.users audit_log row
  PERFORM pg_catalog.set_config('lifecontext.user_id', v_member_uid::text, true);
  SELECT count(*) INTO v_cnt FROM context.audit_log WHERE table_name = 'context.users' AND space = 'u7_newbie';
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: non-admin saw another user''s context.users audit row'; END IF;

  -- Target user CAN see their own context.users audit row
  PERFORM pg_catalog.set_config('lifecontext.user_id', v_newbie_uid::text, true);
  SELECT count(*) INTO v_cnt FROM context.audit_log WHERE table_name = 'context.users' AND space = 'u7_newbie';
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: target user could not see own context.users audit row'; END IF;

  -- 4c. Bidirectional users <-> circles collision guard
  PERFORM pg_catalog.set_config('lifecontext.user_id', v_admin1_uid::text, true);

  v_sqlstate := NULL; v_detail := NULL;
  BEGIN
    INSERT INTO context.circles (name, description) VALUES ('u7_newbie', 'Collision circle');
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS v_sqlstate = RETURNED_SQLSTATE, v_detail = PG_EXCEPTION_DETAIL;
  END;
  IF v_sqlstate <> '23514' OR v_detail <> 'circle_name_reserved' THEN
    RAISE EXCEPTION 'FAIL: circle colliding with user expected 23514/circle_name_reserved, got %/%', v_sqlstate, v_detail;
  END IF;

  v_sqlstate := NULL; v_detail := NULL;
  BEGIN
    PERFORM context.admin_create_user('u7_circle_a', 'Collision user', FALSE, FALSE);
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS v_sqlstate = RETURNED_SQLSTATE, v_detail = PG_EXCEPTION_DETAIL;
  END;
  IF v_sqlstate <> '23514' OR v_detail <> 'username_conflicts_with_circle' THEN
    RAISE EXCEPTION 'FAIL: user colliding with circle expected 23514/username_conflicts_with_circle, got %/%', v_sqlstate, v_detail;
  END IF;

  -- Reserved names rejected on context.users (including lifecontext_app matching Rust DbRole::parse)
  FOREACH v_text IN ARRAY ARRAY['lifecontext_app', 'lifecontext_user', 'lifecontext_vault', 'pg_monitor', 'space_family', 'public'] LOOP
    v_blocked := FALSE;
    BEGIN
      PERFORM context.admin_create_user(v_text, 'Reserved', FALSE, FALSE);
    EXCEPTION WHEN check_violation THEN
      v_blocked := TRUE;
    END;
    IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: reserved username % was allowed', v_text; END IF;
  END LOOP;

  -- 4d. Immutable user_id check (even as owner/superuser!) + Peer-admin protection
  RESET ROLE;
  INSERT INTO mcp.user_identities (issuer, subject, user_id, email)
  VALUES ('https://id.example.com', 'sub-admin2', v_admin2_uid, 'admin2@example.com');

  v_sqlstate := NULL; v_detail := NULL;
  BEGIN
    UPDATE context.users SET id = uuidv7() WHERE id = v_newbie_uid;
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS v_sqlstate = RETURNED_SQLSTATE, v_detail = PG_EXCEPTION_DETAIL;
  END;
  IF v_sqlstate <> '23514' OR v_detail <> 'user_id_immutable' THEN
    RAISE EXCEPTION 'FAIL: user id mutation expected 23514/user_id_immutable, got %/%', v_sqlstate, v_detail;
  END IF;

  SET LOCAL ROLE lifecontext_vault;
  PERFORM pg_catalog.set_config('lifecontext.user_id', v_admin1_uid::text, true);

  v_sqlstate := NULL; v_detail := NULL;
  BEGIN
    PERFORM context.admin_update_user(v_admin2_uid, p_is_admin => FALSE);
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS v_sqlstate = RETURNED_SQLSTATE, v_detail = PG_EXCEPTION_DETAIL;
  END;
  IF v_sqlstate <> '42501' OR v_detail <> 'cannot_modify_co_admin' THEN
    RAISE EXCEPTION 'FAIL: peer-admin demotion expected 42501/cannot_modify_co_admin, got %/%', v_sqlstate, v_detail;
  END IF;

  v_sqlstate := NULL; v_detail := NULL;
  BEGIN
    PERFORM context.admin_update_user(v_admin2_uid, p_enabled => FALSE);
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS v_sqlstate = RETURNED_SQLSTATE, v_detail = PG_EXCEPTION_DETAIL;
  END;
  IF v_sqlstate <> '42501' OR v_detail <> 'cannot_modify_co_admin' THEN
    RAISE EXCEPTION 'FAIL: peer-admin disable expected 42501/cannot_modify_co_admin, got %/%', v_sqlstate, v_detail;
  END IF;

  v_sqlstate := NULL; v_detail := NULL;
  BEGIN
    PERFORM context.admin_update_user(v_admin2_uid, p_can_access_vault => FALSE);
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS v_sqlstate = RETURNED_SQLSTATE, v_detail = PG_EXCEPTION_DETAIL;
  END;
  IF v_sqlstate <> '42501' OR v_detail <> 'cannot_modify_co_admin' THEN
    RAISE EXCEPTION 'FAIL: peer-admin vault revocation expected 42501/cannot_modify_co_admin, got %/%', v_sqlstate, v_detail;
  END IF;

  v_sqlstate := NULL; v_detail := NULL;
  BEGIN
    PERFORM context.admin_update_user(v_admin2_uid, p_new_username => 'u7_admin2_hijacked');
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS v_sqlstate = RETURNED_SQLSTATE, v_detail = PG_EXCEPTION_DETAIL;
  END;
  IF v_sqlstate <> '42501' OR v_detail <> 'cannot_modify_co_admin' THEN
    RAISE EXCEPTION 'FAIL: peer-admin rename expected 42501/cannot_modify_co_admin, got %/%', v_sqlstate, v_detail;
  END IF;

  -- Peer-admin invite takeover blocked once co-admin has >= 1 linked identity
  v_sqlstate := NULL; v_detail := NULL;
  BEGIN
    PERFORM * FROM context.admin_create_invite(v_tok_2, v_admin2_uid, '{}', 3600);
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS v_sqlstate = RETURNED_SQLSTATE, v_detail = PG_EXCEPTION_DETAIL;
  END;
  IF v_sqlstate <> '42501' OR v_detail <> 'cannot_modify_co_admin' THEN
    RAISE EXCEPTION 'FAIL: peer-admin invite takeover expected 42501/cannot_modify_co_admin, got %/%', v_sqlstate, v_detail;
  END IF;

  -- Unlinked co-admin (0 identities) CAN still receive an initial onboarding invite
  SELECT * INTO v_user_row FROM context.admin_create_user('u7_admin_new', 'New Admin', TRUE, TRUE);
  v_admin_new_uid := v_user_row.id;
  PERFORM * FROM context.admin_create_invite(v_tok_3, v_admin_new_uid, '{}', 3600);
  -- Self-disable u7_admin_new (u7_admin1 & u7_admin2 are enabled) so we can verify editing display_name on already-disabled co-admin works!
  PERFORM pg_catalog.set_config('lifecontext.user_id', v_admin_new_uid::text, true);
  PERFORM context.admin_update_user(v_admin_new_uid, p_enabled => FALSE);
  PERFORM pg_catalog.set_config('lifecontext.user_id', v_admin1_uid::text, true);
  SELECT * INTO v_user_row FROM context.admin_update_user(v_admin_new_uid, p_display_name => 'Disabled Co-Admin');
  IF v_user_row.display_name <> 'Disabled Co-Admin' OR v_user_row.enabled THEN
    RAISE EXCEPTION 'FAIL: editing display_name on already-disabled co-admin failed';
  END IF;

  v_sqlstate := NULL; v_detail := NULL;
  BEGIN
    PERFORM context.admin_unlink_identity(v_admin2_uid, 'https://id.example.com', 'sub-admin2');
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS v_sqlstate = RETURNED_SQLSTATE, v_detail = PG_EXCEPTION_DETAIL;
  END;
  IF v_sqlstate <> '42501' OR v_detail <> 'cannot_modify_co_admin' THEN
    RAISE EXCEPTION 'FAIL: peer-admin unlink expected 42501/cannot_modify_co_admin, got %/%', v_sqlstate, v_detail;
  END IF;

  -- ==========================================================================
  -- 4d2. Username Rename: Preserves ALL UUIDv7 Relations, AAD Owner & Syncs Personal Space
  -- ==========================================================================
  -- Create a non-vault admin (u7_novault_admin) and a vaulted user (u7_rename_src)
  -- to prove renaming u7_rename_src -> u7_rename_dst works even when the renaming admin
  -- has NO vault access (trg_guard_vault_space_move cleanly bypassed at depth > 1)!
  SELECT id INTO v_novault_adm_uid FROM context.admin_create_user('u7_novault_admin', 'No Vault Admin', FALSE, TRUE);
  SELECT id INTO v_rename_uid      FROM context.admin_create_user('u7_rename_src', 'Rename Me', TRUE, FALSE);

  INSERT INTO context.circle_members (circle, user_id, role)
  VALUES ('u7_circle_a', v_rename_uid, 'write');

  -- Seed personal vaulted item + secret + file as u7_rename_src
  PERFORM pg_catalog.set_config('lifecontext.user_id', v_rename_uid::text, true);
  INSERT INTO context.items (space, title, body, tags)
  VALUES ('u7_rename_src', 'Rename Vaulted Note', 'Original body before rename', ARRAY['rename'])
  RETURNING id INTO v_rename_item_id;
  INSERT INTO vault.secrets (item_id, data)
  VALUES (v_rename_item_id, '{"token":"RENAME-SECRET"}'::jsonb);
  INSERT INTO vault.files (item_id, filename, mime_type, data)
  VALUES (v_rename_item_id, 'doc.pdf', 'application/pdf', decode('255044462d312e34', 'hex'));

  -- Seed OIDC identity, refresh token, ingest.sources (with legacy aad_owner = 'u7_rename_src') & triage row
  RESET ROLE;
  INSERT INTO mcp.user_identities (issuer, subject, user_id, email)
  VALUES ('https://id.example.com', 'sub-rename', v_rename_uid, 'rename@example.com');
  INSERT INTO mcp.refresh_tokens (token_hash, family_id, oidc_issuer, oidc_subject, user_id, client_id, scope, expires_at)
  VALUES (sha256('rt-rename-1'::bytea), v_family_id, 'https://id.example.com', 'sub-rename', v_rename_uid, 'cli', 'lifecontext', now() + interval '7 days');
  INSERT INTO ingest.sources (owner_user_id, aad_owner, name, kind, config, credentials_enc, credentials_nonce)
  VALUES (
    v_rename_uid, 'u7_rename_src', 'Rename Mailbox', 'imap',
    '{"host":"imap.example.com","port":993,"folders":["INBOX"]}'::jsonb,
    '\x01020304'::bytea, '\x000102030405060708090a0b'::bytea
  )
  RETURNING id INTO v_rename_src_id;
  v_rename_triage := 'email:' || replace(v_rename_src_id::text, '-', '') || ':0123456789abcdef01234567';
  INSERT INTO ingest.email_triage (owner_user_id, source_id, external_key)
  VALUES (v_rename_uid, v_rename_src_id, v_rename_triage);

  -- Act as NON-VAULT admin (lifecontext_user): rename colliding with circle fails 23514/username_conflicts_with_circle
  SET LOCAL ROLE lifecontext_user;
  PERFORM pg_catalog.set_config('lifecontext.user_id', v_novault_adm_uid::text, true);

  v_sqlstate := NULL; v_detail := NULL;
  BEGIN
    PERFORM context.admin_update_user(v_rename_uid, p_new_username => 'u7_circle_a');
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS v_sqlstate = RETURNED_SQLSTATE, v_detail = PG_EXCEPTION_DETAIL;
  END;
  IF v_sqlstate <> '23514' OR v_detail <> 'username_conflicts_with_circle' THEN
    RAISE EXCEPTION 'FAIL: rename colliding with circle expected 23514/username_conflicts_with_circle, got %/%', v_sqlstate, v_detail;
  END IF;

  -- Valid rename: u7_rename_src -> u7_rename_dst succeeds even with vaulted personal item!
  SELECT * INTO v_user_row FROM context.admin_update_user(v_rename_uid, p_new_username => '  U7_Rename_Dst  ');
  IF v_user_row.id <> v_rename_uid OR v_user_row.username <> 'u7_rename_dst' THEN
    RAISE EXCEPTION 'FAIL: rename returned unexpected row: %', v_user_row;
  END IF;

  -- Verify as u7_rename_dst under the EXACT SAME immutable user_id UUID
  RESET ROLE;
  SET LOCAL ROLE lifecontext_vault;
  PERFORM pg_catalog.set_config('lifecontext.user_id', v_rename_uid::text, true);

  SELECT user_id, username, allowed_spaces
  INTO v_who_uid, v_who_user, v_who_spaces
  FROM context.whoami();
  IF v_who_uid <> v_rename_uid
     OR v_who_user <> 'u7_rename_dst'
     OR v_who_spaces <> ARRAY['u7_circle_a', 'u7_rename_dst'] THEN
    RAISE EXCEPTION 'FAIL: post-rename whoami unexpected: uid=% user=% spaces=%', v_who_uid, v_who_user, v_who_spaces;
  END IF;

  -- Personal item space synced cleanly, item_versions preserved (not redacted!), vault secret & file intact
  SELECT count(*) INTO v_cnt
  FROM context.items
  WHERE id = v_rename_item_id AND space = 'u7_rename_dst';
  IF v_cnt <> 1 THEN
    RAISE EXCEPTION 'FAIL: personal item space did not update to u7_rename_dst';
  END IF;

  SELECT count(*) INTO v_cnt
  FROM context.item_versions
  WHERE item_id = v_rename_item_id AND space = 'u7_rename_dst' AND body = 'Original body before rename';
  IF v_cnt <> 1 THEN
    RAISE EXCEPTION 'FAIL: post-rename item_versions missing or redacted';
  END IF;

  SELECT count(*) INTO v_cnt FROM vault.secrets WHERE item_id = v_rename_item_id;
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: renamed user lost vault.secrets access'; END IF;
  SELECT count(*) INTO v_cnt FROM vault.files WHERE item_id = v_rename_item_id;
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: renamed user lost vault.files access'; END IF;

  -- Renamed user STILL sees both INSERT (as u7_rename_src) and UPDATE (as u7_rename_dst) context.users audit rows!
  SELECT count(*) INTO v_cnt FROM context.audit_log WHERE table_name = 'context.users';
  IF v_cnt <> 2 THEN
    RAISE EXCEPTION 'FAIL: renamed user expected 2 own context.users audit rows, got %', v_cnt;
  END IF;

  -- Verify all UUIDv7 FK tables preserved + ingest.sources.aad_owner stayed 'u7_rename_src' verbatim!
  RESET ROLE;
  SELECT count(*) INTO v_cnt FROM context.item_members WHERE item_id = v_rename_item_id AND user_id = v_rename_uid AND role = 'owner';
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: item_members row lost after rename'; END IF;
  SELECT count(*) INTO v_cnt FROM context.circle_members WHERE circle = 'u7_circle_a' AND user_id = v_rename_uid;
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: circle_members row lost after rename'; END IF;
  SELECT count(*) INTO v_cnt FROM mcp.user_identities WHERE user_id = v_rename_uid AND subject = 'sub-rename';
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: user_identities row lost after rename'; END IF;
  SELECT count(*) INTO v_cnt FROM mcp.refresh_tokens WHERE user_id = v_rename_uid AND revoked_at IS NULL;
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: refresh_tokens row lost after rename'; END IF;
  SELECT count(*) INTO v_cnt FROM ingest.sources WHERE id = v_rename_src_id AND owner_user_id = v_rename_uid AND aad_owner = 'u7_rename_src';
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: ingest.sources owner_user_id or aad_owner corrupted after rename'; END IF;
  SELECT count(*) INTO v_cnt FROM ingest.email_triage WHERE owner_user_id = v_rename_uid AND source_id = v_rename_src_id;
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: ingest.email_triage row lost after rename'; END IF;

  -- Self-demote u7_novault_admin so only u7_admin1 & u7_admin2 remain active admins for section 4e
  SET LOCAL ROLE lifecontext_user;
  PERFORM pg_catalog.set_config('lifecontext.user_id', v_novault_adm_uid::text, true);
  PERFORM context.admin_update_user(v_novault_adm_uid, p_is_admin => FALSE);

  -- 4e. Self-demote allowed when another enabled admin exists; then last enabled admin protected!
  RESET ROLE;
  SET LOCAL ROLE lifecontext_vault;
  PERFORM pg_catalog.set_config('lifecontext.user_id', v_admin2_uid::text, true);
  SELECT * INTO v_user_row FROM context.admin_update_user(v_admin2_uid, p_is_admin => FALSE);
  IF v_user_row.is_admin THEN RAISE EXCEPTION 'FAIL: self-demote of u7_admin2 did not clear is_admin'; END IF;

  -- Now u7_admin1 is the LAST enabled admin: self-demote AND self-disable MUST fail with 23514/last_admin_protected
  PERFORM pg_catalog.set_config('lifecontext.user_id', v_admin1_uid::text, true);

  v_sqlstate := NULL; v_detail := NULL;
  BEGIN
    PERFORM context.admin_update_user(v_admin1_uid, p_is_admin => FALSE);
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS v_sqlstate = RETURNED_SQLSTATE, v_detail = PG_EXCEPTION_DETAIL;
  END;
  IF v_sqlstate <> '23514' OR v_detail <> 'last_admin_protected' THEN
    RAISE EXCEPTION 'FAIL: last-admin demote expected 23514/last_admin_protected, got %/%', v_sqlstate, v_detail;
  END IF;

  v_sqlstate := NULL; v_detail := NULL;
  BEGIN
    PERFORM context.admin_update_user(v_admin1_uid, p_enabled => FALSE);
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS v_sqlstate = RETURNED_SQLSTATE, v_detail = PG_EXCEPTION_DETAIL;
  END;
  IF v_sqlstate <> '23514' OR v_detail <> 'last_admin_protected' THEN
    RAISE EXCEPTION 'FAIL: last-admin disable expected 23514/last_admin_protected, got %/%', v_sqlstate, v_detail;
  END IF;

  -- Last enabled admin cannot unlink their last remaining OIDC identity
  RESET ROLE;
  INSERT INTO mcp.user_identities (issuer, subject, user_id)
  VALUES ('https://id.example.com', 'sub-admin1', v_admin1_uid);
  SET LOCAL ROLE lifecontext_vault;
  PERFORM pg_catalog.set_config('lifecontext.user_id', v_admin1_uid::text, true);

  v_sqlstate := NULL; v_detail := NULL;
  BEGIN
    PERFORM context.admin_unlink_identity(v_admin1_uid, 'https://id.example.com', 'sub-admin1');
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS v_sqlstate = RETURNED_SQLSTATE, v_detail = PG_EXCEPTION_DETAIL;
  END;
  IF v_sqlstate <> '23514' OR v_detail <> 'last_admin_protected' THEN
    RAISE EXCEPTION 'FAIL: last-admin unlink last identity expected 23514/last_admin_protected, got %/%', v_sqlstate, v_detail;
  END IF;

  -- ==========================================================================
  -- 5. Invites: Ownership Boundary, Caps, Revocation, Single-Use Redemption,
  --    Starter Circles ASC + Non-Downgrade, Cross-User Conflict Rollback
  -- ==========================================================================
  -- 5a. Circle ownership boundary: admin1 CANNOT attach u7_member_circle or archived u7_archived
  v_sqlstate := NULL; v_detail := NULL;
  BEGIN
    PERFORM * FROM context.admin_create_invite(v_tok_1, v_newbie_uid, ARRAY['u7_member_circle'], 3600);
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS v_sqlstate = RETURNED_SQLSTATE, v_detail = PG_EXCEPTION_DETAIL;
  END;
  IF v_sqlstate <> '42501' OR v_detail <> 'owner_access_required' THEN
    RAISE EXCEPTION 'FAIL: unowned starter circle expected 42501/owner_access_required, got %/%', v_sqlstate, v_detail;
  END IF;

  v_sqlstate := NULL; v_detail := NULL;
  BEGIN
    PERFORM * FROM context.admin_create_invite(v_tok_1, v_newbie_uid, ARRAY['u7_archived'], 3600);
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS v_sqlstate = RETURNED_SQLSTATE, v_detail = PG_EXCEPTION_DETAIL;
  END;
  IF v_sqlstate <> '42501' OR v_detail <> 'owner_access_required' THEN
    RAISE EXCEPTION 'FAIL: archived starter circle expected 42501/owner_access_required, got %/%', v_sqlstate, v_detail;
  END IF;

  -- Make u7_newbie ALREADY an owner of u7_circle_a to verify redeem_invite NEVER downgrades existing owner!
  INSERT INTO context.circle_members (circle, user_id, role) VALUES ('u7_circle_a', v_newbie_uid, 'owner');

  -- Create valid invite with unsorted starter circles ['u7_circle_b', 'u7_circle_a']
  SELECT invite_id INTO v_inv_id
  FROM context.admin_create_invite(v_tok_1, v_newbie_uid, ARRAY['u7_circle_b', 'u7_circle_a'], 3600);

  -- Verify admin_list_users shows user_id + active_invites without token_hash
  SELECT count(*) INTO v_cnt
  FROM context.admin_list_users() u
  WHERE u.user_id = v_newbie_uid
    AND u.username = 'u7_newbie'
    AND jsonb_array_length(u.active_invites) = 1
    AND NOT (u.active_invites->0 ? 'token_hash');
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: admin_list_users active_invites mismatch'; END IF;

  -- Create and revoke a second invite
  SELECT invite_id INTO v_inv_id_2
  FROM context.admin_create_invite(v_tok_revoke, v_newbie_uid, '{}', 3600);
  SELECT context.admin_revoke_invite(v_inv_id_2) INTO v_bool;
  IF NOT v_bool THEN RAISE EXCEPTION 'FAIL: admin_revoke_invite returned FALSE'; END IF;
  -- Second revoke returns FALSE
  SELECT context.admin_revoke_invite(v_inv_id_2) INTO v_bool;
  IF v_bool THEN RAISE EXCEPTION 'FAIL: double admin_revoke_invite returned TRUE'; END IF;

  -- Enforce per-user active invite cap (<= 5): 1 active exists (v_tok_1); add 4 more -> 6th fails!
  PERFORM * FROM context.admin_create_invite(sha256('cap-2'::bytea), v_newbie_uid, '{}', 3600);
  PERFORM * FROM context.admin_create_invite(sha256('cap-3'::bytea), v_newbie_uid, '{}', 3600);
  PERFORM * FROM context.admin_create_invite(sha256('cap-4'::bytea), v_newbie_uid, '{}', 3600);
  PERFORM * FROM context.admin_create_invite(sha256('cap-5'::bytea), v_newbie_uid, '{}', 3600);

  v_sqlstate := NULL; v_detail := NULL;
  BEGIN
    PERFORM * FROM context.admin_create_invite(sha256('cap-6'::bytea), v_newbie_uid, '{}', 3600);
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS v_sqlstate = RETURNED_SQLSTATE, v_detail = PG_EXCEPTION_DETAIL;
  END;
  IF v_sqlstate <> '23514' OR v_detail <> 'invite_limit_exceeded' THEN
    RAISE EXCEPTION 'FAIL: 6th invite expected 23514/invite_limit_exceeded, got %/%', v_sqlstate, v_detail;
  END IF;

  -- Create an invite for u7_vaulted (to test cross-user conflict rollback)
  SELECT invite_id INTO v_inv_id_3
  FROM context.admin_create_invite(v_tok_conflict, v_vaulted_uid, '{}', 3600);

  -- Insert an already-expired invite and an invite from a disabled creator as owner
  RESET ROLE;
  INSERT INTO mcp.user_invites (token_hash, user_id, created_by, created_by_user_id, starter_circles, expires_at)
  VALUES
    (v_tok_expired, v_vaulted_uid, 'u7_admin1', v_admin1_uid, '{}', now() - interval '1 minute'),
    (v_tok_disabled_c, v_vaulted_uid, 'u7_admin_new', v_admin_new_uid, ARRAY['u7_circle_a'], now() + interval '1 hour');

  -- Switch to lifecontext_mcp on main_pool for mcp.redeem_invite & mcp.touch_identity_login
  PERFORM pg_catalog.set_config('lifecontext.user_id', '', true);
  SET LOCAL SESSION AUTHORIZATION lifecontext_mcp;

  -- 5b. Revoked and expired invites fail with 23514/invite_invalid_or_expired
  v_sqlstate := NULL; v_detail := NULL;
  BEGIN
    PERFORM * FROM mcp.redeem_invite(v_tok_revoke, 'https://id.example.com', 'sub-newbie', 'newbie@example.com');
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS v_sqlstate = RETURNED_SQLSTATE, v_detail = PG_EXCEPTION_DETAIL;
  END;
  IF v_sqlstate <> '23514' OR v_detail <> 'invite_invalid_or_expired' THEN
    RAISE EXCEPTION 'FAIL: revoked invite expected 23514/invite_invalid_or_expired, got %/%', v_sqlstate, v_detail;
  END IF;

  v_sqlstate := NULL; v_detail := NULL;
  BEGIN
    PERFORM * FROM mcp.redeem_invite(v_tok_expired, 'https://id.example.com', 'sub-vaulted', 'vaulted@example.com');
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS v_sqlstate = RETURNED_SQLSTATE, v_detail = PG_EXCEPTION_DETAIL;
  END;
  IF v_sqlstate <> '23514' OR v_detail <> 'invite_invalid_or_expired' THEN
    RAISE EXCEPTION 'FAIL: expired invite expected 23514/invite_invalid_or_expired, got %/%', v_sqlstate, v_detail;
  END IF;

  -- Reject '__legacy__' and non-http(s) issuers on mcp.redeem_invite
  FOREACH v_text IN ARRAY ARRAY['__legacy__', 'ftp://id.example.com', 'not-a-url'] LOOP
    v_sqlstate := NULL;
    BEGIN
      PERFORM * FROM mcp.redeem_invite(v_tok_conflict, v_text, 'sub-bad-iss', '');
    EXCEPTION WHEN OTHERS THEN
      GET STACKED DIAGNOSTICS v_sqlstate = RETURNED_SQLSTATE;
    END;
    IF v_sqlstate <> '22023' THEN
      RAISE EXCEPTION 'FAIL: redeem_invite with invalid issuer % expected 22023, got %', v_text, v_sqlstate;
    END IF;
  END LOOP;

  -- Invite whose creator (u7_admin_new) is disabled does NOT grant starter_circles
  PERFORM * FROM mcp.redeem_invite(v_tok_disabled_c, 'https://id.example.com', 'sub-vaulted-2', 'v2@example.com');
  RESET SESSION AUTHORIZATION;
  SELECT count(*) INTO v_cnt FROM context.circle_members WHERE circle = 'u7_circle_a' AND user_id = v_vaulted_uid;
  IF v_cnt <> 0 THEN
    RAISE EXCEPTION 'FAIL: invite from disabled creator unexpectedly granted starter_circles';
  END IF;
  SET LOCAL SESSION AUTHORIZATION lifecontext_mcp;

  -- 5c. Cross-user identity conflict (sub-admin2 already belongs to u7_admin2!) MUST fail 23505
  --     AND roll back cleanly WITHOUT consuming v_tok_conflict!
  v_sqlstate := NULL; v_detail := NULL;
  BEGIN
    PERFORM * FROM mcp.redeem_invite(v_tok_conflict, 'https://id.example.com', 'sub-admin2', 'stolen@example.com');
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS v_sqlstate = RETURNED_SQLSTATE, v_detail = PG_EXCEPTION_DETAIL;
  END;
  IF v_sqlstate <> '23505' OR v_detail <> 'identity_already_linked' THEN
    RAISE EXCEPTION 'FAIL: cross-user conflict expected 23505/identity_already_linked, got %/%', v_sqlstate, v_detail;
  END IF;

  -- Confirm v_tok_conflict was NOT consumed (redeemed_at IS NULL) and can now be redeemed by a fresh subject!
  SELECT count(*) INTO v_cnt FROM mcp.user_invites WHERE token_hash = v_tok_conflict AND redeemed_at IS NULL;
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: conflict rollback consumed v_tok_conflict'; END IF;

  SELECT user_id, username, can_access_vault, is_admin
  INTO v_redeem_uid, v_redeem_user, v_redeem_vault, v_redeem_admin
  FROM mcp.redeem_invite(v_tok_conflict, 'https://id.example.com', 'sub-vaulted', 'vaulted@example.com');
  IF v_redeem_uid <> v_vaulted_uid OR v_redeem_user <> 'u7_vaulted' OR NOT v_redeem_vault OR v_redeem_admin THEN
    RAISE EXCEPTION 'FAIL: unexpected redeem_invite result for u7_vaulted';
  END IF;

  -- 5d. Redeem v_tok_1 for u7_newbie with oversized (>320 char) email -> truncated to 320, starter circles applied,
  --     existing owner in u7_circle_a NOT downgraded, and lifecontext.user_id reset to empty!
  SELECT user_id, username INTO v_redeem_uid, v_redeem_user
  FROM mcp.redeem_invite(v_tok_1, 'https://id.example.com', 'sub-newbie', repeat('a', 350));
  IF v_redeem_uid <> v_newbie_uid OR v_redeem_user <> 'u7_newbie' THEN
    RAISE EXCEPTION 'FAIL: expected u7_newbie, got (%, %)', v_redeem_uid, v_redeem_user;
  END IF;

  IF NULLIF(btrim(COALESCE(pg_catalog.current_setting('lifecontext.user_id', true), '')), '') IS NOT NULL THEN
    RAISE EXCEPTION 'FAIL: mcp.redeem_invite leaked lifecontext.user_id GUC after return';
  END IF;

  SELECT email INTO v_email FROM mcp.user_identities WHERE issuer = 'https://id.example.com' AND subject = 'sub-newbie';
  IF char_length(v_email) <> 320 THEN
    RAISE EXCEPTION 'FAIL: expected truncated 320-char email, got len=%', char_length(v_email);
  END IF;

  -- Single-use atomicity: redeeming v_tok_1 a second time MUST fail!
  v_sqlstate := NULL; v_detail := NULL;
  BEGIN
    PERFORM * FROM mcp.redeem_invite(v_tok_1, 'https://id.example.com', 'sub-newbie', 'newbie@example.com');
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS v_sqlstate = RETURNED_SQLSTATE, v_detail = PG_EXCEPTION_DETAIL;
  END;
  IF v_sqlstate <> '23514' OR v_detail <> 'invite_invalid_or_expired' THEN
    RAISE EXCEPTION 'FAIL: double redemption expected 23514/invite_invalid_or_expired, got %/%', v_sqlstate, v_detail;
  END IF;

  -- Verify starter circles & non-downgrade as owner
  RESET SESSION AUTHORIZATION;
  SELECT role INTO v_text FROM context.circle_members WHERE circle = 'u7_circle_a' AND user_id = v_newbie_uid;
  IF v_text <> 'owner' THEN RAISE EXCEPTION 'FAIL: redeem_invite downgraded existing circle owner to %', v_text; END IF;
  SELECT role INTO v_text FROM context.circle_members WHERE circle = 'u7_circle_b' AND user_id = v_newbie_uid;
  IF v_text <> 'write' THEN RAISE EXCEPTION 'FAIL: redeem_invite did not add u7_newbie to u7_circle_b as write'; END IF;

  -- Verify audit_log NEVER recorded token_hash or email for invites/identities
  SELECT count(*) INTO v_cnt FROM context.audit_log
  WHERE table_name IN ('mcp.user_invites', 'mcp.user_identities')
    AND (COALESCE(new_data::text, '') LIKE '%@example.com%' OR COALESCE(new_data::text, '') LIKE '%token_hash%');
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: sensitive email or token_hash leaked into audit_log'; END IF;

  -- Test mcp.touch_identity_login (keeps email when NULL, updates when non-empty)
  SET LOCAL SESSION AUTHORIZATION lifecontext_mcp;
  PERFORM mcp.touch_identity_login('https://id.example.com', 'sub-vaulted', NULL);
  SELECT email, last_login_at INTO v_email, v_last_login
  FROM mcp.user_identities WHERE issuer = 'https://id.example.com' AND subject = 'sub-vaulted';
  IF v_email <> 'vaulted@example.com' OR v_last_login IS NULL THEN
    RAISE EXCEPTION 'FAIL: touch_identity_login with NULL email did not preserve email or set last_login_at';
  END IF;

  PERFORM mcp.touch_identity_login('https://id.example.com', 'sub-vaulted', 'updated@example.com');
  SELECT email INTO v_email FROM mcp.user_identities WHERE issuer = 'https://id.example.com' AND subject = 'sub-vaulted';
  IF v_email <> 'updated@example.com' THEN
    RAISE EXCEPTION 'FAIL: touch_identity_login did not update email';
  END IF;

  -- ==========================================================================
  -- 6. tokens_valid_after + context.revoke_user_sessions (self & admin) + Disable Atomicity
  -- ==========================================================================
  -- Verify mcp.refresh_tokens.oidc_issuer has NO backfill default (omitting oidc_issuer fails 23502)
  v_sqlstate := NULL;
  BEGIN
    INSERT INTO mcp.refresh_tokens (token_hash, family_id, oidc_subject, user_id, client_id, scope, expires_at)
    VALUES (sha256('rt-no-iss'::bytea), v_family_id, 'sub-vaulted', v_vaulted_uid, 'cli', 'lifecontext', now() + interval '1 day');
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS v_sqlstate = RETURNED_SQLSTATE;
  END;
  IF v_sqlstate <> '23502' THEN
    RAISE EXCEPTION 'FAIL: omitting oidc_issuer on refresh_tokens expected 23502, got %', v_sqlstate;
  END IF;

  -- Insert 2 active refresh tokens for u7_vaulted and 1 for u7_newbie as lifecontext_mcp
  INSERT INTO mcp.refresh_tokens (token_hash, family_id, oidc_issuer, oidc_subject, user_id, client_id, scope, expires_at)
  VALUES
    (sha256('rt-v-1'::bytea), v_family_id, 'https://id.example.com', 'sub-vaulted', v_vaulted_uid, 'cli', 'lifecontext', now() + interval '7 days'),
    (sha256('rt-v-2'::bytea), v_family_id, 'https://id.example.com', 'sub-vaulted', v_vaulted_uid, 'cli', 'lifecontext', now() + interval '7 days'),
    (sha256('rt-n-1'::bytea), v_family_id, 'https://id.example.com', 'sub-newbie',  v_newbie_uid,  'cli', 'lifecontext', now() + interval '7 days');

  -- 6a. Non-admin u7_vaulted CANNOT revoke u7_newbie's sessions
  RESET SESSION AUTHORIZATION;
  SET LOCAL ROLE lifecontext_vault;
  PERFORM pg_catalog.set_config('lifecontext.user_id', v_vaulted_uid::text, true);

  v_sqlstate := NULL; v_detail := NULL;
  BEGIN
    PERFORM context.revoke_user_sessions(v_newbie_uid);
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS v_sqlstate = RETURNED_SQLSTATE, v_detail = PG_EXCEPTION_DETAIL;
  END;
  IF v_sqlstate <> '42501' OR v_detail <> 'admin_access_required' THEN
    RAISE EXCEPTION 'FAIL: non-admin revoking other user expected 42501/admin_access_required, got %/%', v_sqlstate, v_detail;
  END IF;

  -- 6b. Non-admin u7_vaulted CAN revoke SELF sessions (returns 2, advances past '-infinity',
  --     and a same-second re-revocation advances monotonically past any clamped second!)
  SELECT context.revoke_user_sessions(v_vaulted_uid) INTO v_big_cnt;
  IF v_big_cnt <> 2 THEN
    RAISE EXCEPTION 'FAIL: self revoke_user_sessions expected 2 revoked tokens, got %', v_big_cnt;
  END IF;

  RESET ROLE;
  SELECT tokens_valid_after INTO v_tva FROM context.users WHERE id = v_vaulted_uid;
  IF v_tva <= '-infinity'::TIMESTAMPTZ THEN
    RAISE EXCEPTION 'FAIL: tokens_valid_after was not advanced by revoke_user_sessions';
  END IF;

  SET LOCAL ROLE lifecontext_vault;
  PERFORM pg_catalog.set_config('lifecontext.user_id', v_vaulted_uid::text, true);
  PERFORM context.revoke_user_sessions(v_vaulted_uid);
  RESET ROLE;
  SELECT tokens_valid_after INTO v_tva_2 FROM context.users WHERE id = v_vaulted_uid;
  IF v_tva_2 < date_trunc('second', v_tva) + interval '1 second' THEN
    RAISE EXCEPTION 'FAIL: same-second re-revocation did not advance tokens_valid_after past clamped second (% -> %)', v_tva, v_tva_2;
  END IF;

  -- 6c. Admin disabling u7_newbie atomically advances tokens_valid_after, revokes refresh tokens & pending invites!
  SET LOCAL ROLE lifecontext_vault;
  PERFORM pg_catalog.set_config('lifecontext.user_id', v_admin1_uid::text, true);
  SELECT * INTO v_user_row FROM context.admin_update_user(v_newbie_uid, p_enabled => FALSE);
  IF v_user_row.enabled OR v_user_row.tokens_valid_after <= '-infinity'::TIMESTAMPTZ THEN
    RAISE EXCEPTION 'FAIL: disabling u7_newbie did not set enabled=FALSE and advance tokens_valid_after';
  END IF;

  -- Disabled user no longer resolves via resolve_user_id() or user_exists()
  IF context.resolve_user_id('u7_newbie') IS NOT NULL OR context.user_exists('u7_newbie') THEN
    RAISE EXCEPTION 'FAIL: disabled u7_newbie still resolved via resolve_user_id()/user_exists()';
  END IF;

  RESET ROLE;
  SELECT count(*) INTO v_cnt FROM mcp.refresh_tokens WHERE user_id = v_newbie_uid AND revoked_at IS NULL;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: disabling u7_newbie left % active refresh tokens', v_cnt; END IF;
  SELECT count(*) INTO v_cnt FROM mcp.user_invites WHERE user_id = v_newbie_uid AND redeemed_at IS NULL AND revoked_at IS NULL;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: disabling u7_newbie left % pending invites', v_cnt; END IF;

  -- Disabled user cannot receive new invites
  SET LOCAL ROLE lifecontext_vault;
  PERFORM pg_catalog.set_config('lifecontext.user_id', v_admin1_uid::text, true);
  v_sqlstate := NULL; v_detail := NULL;
  BEGIN
    PERFORM * FROM context.admin_create_invite(v_tok_reinvite, v_newbie_uid, '{}', 3600);
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS v_sqlstate = RETURNED_SQLSTATE, v_detail = PG_EXCEPTION_DETAIL;
  END;
  IF v_sqlstate <> '42501' OR v_detail <> 'user_disabled' THEN
    RAISE EXCEPTION 'FAIL: invite for disabled user expected 42501/user_disabled, got %/%', v_sqlstate, v_detail;
  END IF;

  -- Admin can unlink a non-admin identity
  SELECT context.admin_unlink_identity(v_vaulted_uid, 'https://id.example.com', 'sub-vaulted') INTO v_bool;
  IF NOT v_bool THEN RAISE EXCEPTION 'FAIL: admin_unlink_identity returned FALSE for u7_vaulted'; END IF;

  -- ==========================================================================
  -- 7. mcp.bind_legacy_issuer Validation & Idempotent Rebinding
  -- ==========================================================================
  RESET ROLE;
  -- Seed both a unique legacy row and a same-user duplicate (already bound to canonical issuer)
  -- to prove mcp.bind_legacy_issuer deduplicates same-user rows cleanly without 23505.
  INSERT INTO mcp.user_identities (issuer, subject, user_id)
  VALUES
    ('__legacy__', 'sub-legacy-member', v_member_uid),
    ('__legacy__', 'sub-dup-member', v_member_uid),
    ('https://id.example.com/auth/v1', 'sub-dup-member', v_member_uid);

  INSERT INTO mcp.refresh_tokens (token_hash, family_id, oidc_issuer, oidc_subject, user_id, client_id, scope, expires_at)
  VALUES (sha256('rt-legacy-1'::bytea), v_family_id, '__legacy__', 'sub-legacy-member', v_member_uid, 'cli', 'lifecontext', now() + interval '7 days');

  SET LOCAL SESSION AUTHORIZATION lifecontext_mcp;

  -- Reject empty, '__legacy__', non-http(s), or whitespace issuers (22023)
  FOREACH v_text IN ARRAY ARRAY['', '   ', '__legacy__', 'ftp://id.example.com', 'not-a-url', 'https://id.example.com/bad space'] LOOP
    v_sqlstate := NULL;
    BEGIN
      PERFORM mcp.bind_legacy_issuer(v_text);
    EXCEPTION WHEN OTHERS THEN
      GET STACKED DIAGNOSTICS v_sqlstate = RETURNED_SQLSTATE;
    END;
    IF v_sqlstate <> '22023' THEN
      RAISE EXCEPTION 'FAIL: bind_legacy_issuer(%) expected 22023, got %', v_text, v_sqlstate;
    END IF;
  END LOOP;

  -- Valid canonical issuer deduplicates 1 + rebinds 1 identity + 1 refresh_token = 3 rows
  SELECT mcp.bind_legacy_issuer('https://id.example.com/auth/v1') INTO v_big_cnt;
  IF v_big_cnt <> 3 THEN
    RAISE EXCEPTION 'FAIL: bind_legacy_issuer expected 3 processed rows, got %', v_big_cnt;
  END IF;

  -- Second call is a permanent no-op returning 0
  SELECT mcp.bind_legacy_issuer('https://id.example.com/auth/v1') INTO v_big_cnt;
  IF v_big_cnt <> 0 THEN
    RAISE EXCEPTION 'FAIL: second bind_legacy_issuer expected 0, got %', v_big_cnt;
  END IF;

  -- ==========================================================================
  -- 8. mcp.provision_oidc_user: JIT Provisioning, Idempotency, Fail-Closed
  --    Disabled Guard, Slug Collision & Reserved Prefixing, Role Firewall
  -- ==========================================================================
  -- Clear lifecontext.user_id GUC (main_pool calls run without lifecontext.user_id set)
  PERFORM pg_catalog.set_config('lifecontext.user_id', '', true);
  PERFORM pg_catalog.set_config('lifecontext.actor', '', true);
  PERFORM pg_catalog.set_config('lifecontext.reason', '', true);

  -- 8a. Provision a new user with vault = TRUE and starter circles (active + archived + missing)
  SELECT user_id, username, display_name, can_access_vault, is_admin, enabled, created
  INTO v_prov_uid, v_prov_user, v_prov_display, v_prov_vault, v_prov_admin, v_prov_enabled, v_prov_created
  FROM mcp.provision_oidc_user(
    'https://accounts.google.com',
    'google-sub-alice',
    '  Alice.Smith!! ',
    '  Alice Smith  ',
    'alice@example.com',
    TRUE,
    ARRAY['u7_circle_b', 'u7_archived', 'u7_nonexistent', 'u7_circle_a']
  );

  IF v_prov_uid IS NULL
     OR v_prov_user <> 'alice_smith'
     OR v_prov_display <> 'Alice Smith'
     OR NOT v_prov_vault
     OR v_prov_admin
     OR NOT v_prov_enabled
     OR NOT v_prov_created THEN
    RAISE EXCEPTION 'FAIL: provision_oidc_user unexpected row: uid=% user=% display=% vault=% admin=% enabled=% created=%',
      v_prov_uid, v_prov_user, v_prov_display, v_prov_vault, v_prov_admin, v_prov_enabled, v_prov_created;
  END IF;

  -- Verify lifecontext.user_id / actor / reason GUCs did NOT leak after return
  IF NULLIF(btrim(COALESCE(pg_catalog.current_setting('lifecontext.user_id', true), '')), '') IS NOT NULL THEN
    RAISE EXCEPTION 'FAIL: mcp.provision_oidc_user leaked lifecontext.user_id GUC';
  END IF;

  -- Verify starter circles joined (u7_circle_a & u7_circle_b as write; archived & missing skipped)
  RESET SESSION AUTHORIZATION;
  SELECT count(*) INTO v_cnt
  FROM context.circle_members
  WHERE user_id = v_prov_uid AND role = 'write' AND circle IN ('u7_circle_a', 'u7_circle_b');
  IF v_cnt <> 2 THEN
    RAISE EXCEPTION 'FAIL: provision_oidc_user expected 2 active starter circles, got %', v_cnt;
  END IF;
  SELECT count(*) INTO v_cnt
  FROM context.circle_members
  WHERE user_id = v_prov_uid AND circle = 'u7_archived';
  IF v_cnt <> 0 THEN
    RAISE EXCEPTION 'FAIL: provision_oidc_user unexpectedly joined archived circle';
  END IF;

  -- Verify audit_log recorded oidc_auto_provision context without leaking email
  SELECT count(*) INTO v_cnt
  FROM context.audit_log
  WHERE table_name = 'context.users'
    AND action = 'INSERT'
    AND space = 'alice_smith'
    AND new_data->>'user_id' = v_prov_uid::text
    AND actor_app = 'oidc_auto_provision'
    AND change_reason = 'auto-provisioned via https://accounts.google.com';
  IF v_cnt <> 1 THEN
    RAISE EXCEPTION 'FAIL: provision_oidc_user did not write expected context.users audit row';
  END IF;
  SELECT count(*) INTO v_cnt
  FROM context.audit_log
  WHERE table_name = 'mcp.user_identities'
    AND space = 'alice_smith'
    AND COALESCE(new_data::text, '') LIKE '%alice@example.com%';
  IF v_cnt <> 0 THEN
    RAISE EXCEPTION 'FAIL: provision_oidc_user leaked email into audit_log';
  END IF;

  -- 8b. Re-calling for same (issuer, subject) is idempotent (created = FALSE) & returns SAME user_id
  SET LOCAL SESSION AUTHORIZATION lifecontext_mcp;
  SELECT user_id, username, display_name, can_access_vault, is_admin, enabled, created
  INTO v_prov_uid_2, v_prov_user, v_prov_display, v_prov_vault, v_prov_admin, v_prov_enabled, v_prov_created
  FROM mcp.provision_oidc_user(
    'https://accounts.google.com',
    'google-sub-alice',
    'ignored_slug',
    'Ignored Display',
    'alice.updated@example.com',
    FALSE,
    '{}'
  );
  IF v_prov_uid_2 <> v_prov_uid
     OR v_prov_user <> 'alice_smith'
     OR v_prov_display <> 'Alice Smith'
     OR NOT v_prov_vault
     OR v_prov_admin
     OR NOT v_prov_enabled
     OR v_prov_created THEN
    RAISE EXCEPTION 'FAIL: idempotent provision_oidc_user mismatch: uid=% user=% created=%', v_prov_uid_2, v_prov_user, v_prov_created;
  END IF;

  SELECT email INTO v_email
  FROM mcp.user_identities
  WHERE issuer = 'https://accounts.google.com' AND subject = 'google-sub-alice';
  IF v_email <> 'alice.updated@example.com' THEN
    RAISE EXCEPTION 'FAIL: idempotent provision_oidc_user did not update email, got %', v_email;
  END IF;

  -- Re-calling with empty email preserves existing email
  PERFORM * FROM mcp.provision_oidc_user(
    'https://accounts.google.com',
    'google-sub-alice',
    'ignored_slug',
    '',
    '',
    FALSE,
    '{}'
  );
  SELECT email INTO v_email
  FROM mcp.user_identities
  WHERE issuer = 'https://accounts.google.com' AND subject = 'google-sub-alice';
  IF v_email <> 'alice.updated@example.com' THEN
    RAISE EXCEPTION 'FAIL: provision_oidc_user with empty email overwrote email with %', v_email;
  END IF;

  -- 8c. Calling for a disabled user's (issuer, subject) MUST fail closed 42501/user_disabled
  --     and NEVER re-enable or create a second account!
  RESET SESSION AUTHORIZATION;
  SELECT count(*) INTO v_user_cnt_pre FROM context.users;
  SET LOCAL SESSION AUTHORIZATION lifecontext_mcp;

  v_sqlstate := NULL; v_detail := NULL;
  BEGIN
    PERFORM * FROM mcp.provision_oidc_user(
      'https://id.example.com',
      'sub-newbie',
      'u7_newbie',
      'Newbie Retry',
      'newbie@example.com',
      FALSE,
      '{}'
    );
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS v_sqlstate = RETURNED_SQLSTATE, v_detail = PG_EXCEPTION_DETAIL;
  END;
  IF v_sqlstate <> '42501' OR v_detail <> 'user_disabled' THEN
    RAISE EXCEPTION 'FAIL: disabled user provision_oidc_user expected 42501/user_disabled, got %/%', v_sqlstate, v_detail;
  END IF;

  RESET SESSION AUTHORIZATION;
  SELECT count(*) INTO v_user_cnt_post FROM context.users;
  IF v_user_cnt_post <> v_user_cnt_pre THEN
    RAISE EXCEPTION 'FAIL: disabled user provision_oidc_user created a new user (% -> %)', v_user_cnt_pre, v_user_cnt_post;
  END IF;
  SELECT enabled INTO v_bool FROM context.users WHERE id = v_newbie_uid;
  IF v_bool THEN
    RAISE EXCEPTION 'FAIL: disabled user u7_newbie was re-enabled by provision_oidc_user';
  END IF;

  -- 8d. Slug collisions with existing users AND existing circles allocate _2, _3 deterministically
  SET LOCAL SESSION AUTHORIZATION lifecontext_mcp;
  SELECT username, can_access_vault, is_admin, created
  INTO v_prov_user, v_prov_vault, v_prov_admin, v_prov_created
  FROM mcp.provision_oidc_user(
    'https://accounts.google.com',
    'google-sub-alice-2',
    'alice_smith',
    'Alice Two',
    'alice2@example.com',
    FALSE,
    '{}'
  );
  IF v_prov_user <> 'alice_smith_2' OR v_prov_vault OR v_prov_admin OR NOT v_prov_created THEN
    RAISE EXCEPTION 'FAIL: first user collision expected alice_smith_2, got %', v_prov_user;
  END IF;

  SELECT username INTO v_prov_user
  FROM mcp.provision_oidc_user(
    'https://accounts.google.com',
    'google-sub-alice-3',
    'alice_smith',
    'Alice Three',
    'alice3@example.com',
    FALSE,
    '{}'
  );
  IF v_prov_user <> 'alice_smith_3' THEN
    RAISE EXCEPTION 'FAIL: second user collision expected alice_smith_3, got %', v_prov_user;
  END IF;

  SELECT username INTO v_prov_user
  FROM mcp.provision_oidc_user(
    'https://accounts.google.com',
    'google-sub-circle-collide',
    'u7_circle_a',
    'Circle Collide',
    'cc@example.com',
    FALSE,
    '{}'
  );
  IF v_prov_user <> 'u7_circle_a_2' THEN
    RAISE EXCEPTION 'FAIL: circle collision expected u7_circle_a_2, got %', v_prov_user;
  END IF;

  -- 63-char slug collision truncates base so total length stays <= 63
  SELECT username INTO v_prov_user
  FROM mcp.provision_oidc_user(
    'https://accounts.google.com',
    'google-sub-long-1',
    repeat('z', 80),
    'Long One',
    '',
    FALSE,
    '{}'
  );
  IF char_length(v_prov_user) <> 63 OR v_prov_user <> repeat('z', 63) THEN
    RAISE EXCEPTION 'FAIL: long slug 1 unexpected: len=% val=%', char_length(v_prov_user), v_prov_user;
  END IF;

  SELECT username INTO v_prov_user
  FROM mcp.provision_oidc_user(
    'https://accounts.google.com',
    'google-sub-long-2',
    repeat('z', 80),
    'Long Two',
    '',
    FALSE,
    '{}'
  );
  IF char_length(v_prov_user) <> 63 OR v_prov_user <> repeat('z', 61) || '_2' THEN
    RAISE EXCEPTION 'FAIL: long slug 2 unexpected: len=% val=%', char_length(v_prov_user), v_prov_user;
  END IF;

  -- 8e. Reserved slugs, numeric starts, and empty slugs are safely prefixed with u_
  FOREACH v_text IN ARRAY ARRAY['postgres', 'lifecontext_mcp', 'space_foo', 'pg_bar', '12345', ''] LOOP
    SELECT username INTO v_prov_user
    FROM mcp.provision_oidc_user(
      'https://accounts.google.com',
      'google-sub-reserved-' || v_text,
      v_text,
      'Reserved Test',
      '',
      FALSE,
      '{}'
    );
    IF v_prov_user NOT LIKE 'u_%' OR v_prov_user !~ '^[a-z][a-z0-9_]*$' THEN
      RAISE EXCEPTION 'FAIL: reserved slug % mapped to unsafe username %', v_text, v_prov_user;
    END IF;
  END LOOP;

  -- 8e2. Collisions on bare 'space' and 'pg' must NEVER generate forbidden 'space_2'/'pg_2'
  FOREACH v_text IN ARRAY ARRAY['space', 'pg'] LOOP
    SELECT username INTO v_prov_user
    FROM mcp.provision_oidc_user('https://accounts.google.com', 'google-sub-' || v_text || '-1', v_text, 'First', '', FALSE, '{}');
    IF v_prov_user <> v_text THEN
      RAISE EXCEPTION 'FAIL: first bare % slug expected %, got %', v_text, v_text, v_prov_user;
    END IF;

    SELECT username INTO v_prov_user
    FROM mcp.provision_oidc_user('https://accounts.google.com', 'google-sub-' || v_text || '-2', v_text, 'Second', '', FALSE, '{}');
    IF v_prov_user <> 'u_' || v_text THEN
      RAISE EXCEPTION 'FAIL: colliding bare % slug expected u_%, got %', v_text, v_text, v_prov_user;
    END IF;

    SELECT username INTO v_prov_user
    FROM mcp.provision_oidc_user('https://accounts.google.com', 'google-sub-' || v_text || '-3', v_text, 'Third', '', FALSE, '{}');
    IF v_prov_user <> 'u_' || v_text || '_2' THEN
      RAISE EXCEPTION 'FAIL: third bare % slug expected u_%_2, got %', v_text, v_text, v_prov_user;
    END IF;
  END LOOP;

  -- 8f. Invalid inputs fail with 22023
  v_sqlstate := NULL;
  BEGIN
    PERFORM * FROM mcp.provision_oidc_user('__legacy__', 'sub-x', 'bob', 'Bob', '', FALSE, '{}');
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS v_sqlstate = RETURNED_SQLSTATE;
  END;
  IF v_sqlstate <> '22023' THEN
    RAISE EXCEPTION 'FAIL: __legacy__ issuer expected 22023, got %', v_sqlstate;
  END IF;

  v_sqlstate := NULL;
  BEGIN
    PERFORM * FROM mcp.provision_oidc_user('https://accounts.google.com', repeat('s', 256), 'bob', 'Bob', '', FALSE, '{}');
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS v_sqlstate = RETURNED_SQLSTATE;
  END;
  IF v_sqlstate <> '22023' THEN
    RAISE EXCEPTION 'FAIL: >255 char subject expected 22023, got %', v_sqlstate;
  END IF;

  v_sqlstate := NULL;
  BEGIN
    PERFORM * FROM mcp.provision_oidc_user('https://accounts.google.com', 'sub-ctrl', 'bob', E'Bob\nBad', '', FALSE, '{}');
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS v_sqlstate = RETURNED_SQLSTATE;
  END;
  IF v_sqlstate <> '22023' THEN
    RAISE EXCEPTION 'FAIL: control char in display_name expected 22023, got %', v_sqlstate;
  END IF;

  -- 8g. lifecontext_user and lifecontext_vault CANNOT execute mcp.provision_oidc_user
  RESET SESSION AUTHORIZATION;
  IF pg_catalog.has_function_privilege(
    'lifecontext_user',
    'mcp.provision_oidc_user(TEXT, TEXT, TEXT, TEXT, TEXT, BOOLEAN, TEXT[])',
    'EXECUTE'
  ) THEN
    RAISE EXCEPTION 'FAIL: lifecontext_user has EXECUTE on mcp.provision_oidc_user';
  END IF;

  IF pg_catalog.has_function_privilege(
    'lifecontext_vault',
    'mcp.provision_oidc_user(TEXT, TEXT, TEXT, TEXT, TEXT, BOOLEAN, TEXT[])',
    'EXECUTE'
  ) THEN
    RAISE EXCEPTION 'FAIL: lifecontext_vault has EXECUTE on mcp.provision_oidc_user';
  END IF;

  SET LOCAL SESSION AUTHORIZATION lifecontext_user;
  v_blocked := FALSE;
  BEGIN
    PERFORM * FROM mcp.provision_oidc_user('https://accounts.google.com', 'sub-sneaky', 'sneaky', 'Sneaky', '', FALSE, '{}');
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: lifecontext_user executed mcp.provision_oidc_user';
  END IF;

  RESET SESSION AUTHORIZATION;
  SET LOCAL SESSION AUTHORIZATION lifecontext_vault;
  v_blocked := FALSE;
  BEGIN
    PERFORM * FROM mcp.provision_oidc_user('https://accounts.google.com', 'sub-sneaky-v', 'sneaky_v', 'Sneaky V', '', TRUE, '{}');
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: lifecontext_vault executed mcp.provision_oidc_user';
  END IF;

  RAISE NOTICE 'PASS: 07_sql_users_and_admin.sql';
END $$;

ROLLBACK;

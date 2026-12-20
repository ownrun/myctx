-- SQL Test Suite 07: SQL-Managed Users (UUIDv7 Internal Identity),
-- Fail-Closed Empty/Invalid GUC, context.user_directory, Scoped Vault Defense-in-Depth,
-- Immutable user_id, Username Rename + Space Sync + AAD Preservation,
-- Bidirectional users <-> circles Collision Guard, Invite Lifecycle (issuer/email pinning),
-- Self-Service Session Revocation, and mcp.provision_oidc_user JIT Provisioning.

BEGIN;

-- Seed initial test users as owner/superuser (offline operator model; zero runtime admin)
INSERT INTO context.users (username, display_name, enabled)
VALUES
  ('u7_owner1',  'Owner One', TRUE),
  ('u7_owner2',  'Owner Two', TRUE),
  ('u7_member',  'Member',    TRUE),
  ('u7_vaulted', 'Vaulted',   TRUE);

DO $$
DECLARE
  v_owner1_uid       UUID := context.resolve_user_id('u7_owner1');
  v_owner2_uid       UUID := context.resolve_user_id('u7_owner2');
  v_member_uid       UUID := context.resolve_user_id('u7_member');
  v_vaulted_uid      UUID := context.resolve_user_id('u7_vaulted');
  v_newbie_uid       UUID;
  v_disabled_c_uid   UUID;
  v_rename_uid       UUID;
  v_rename_document_id   UUID;
  v_rename_src_id    UUID;
  v_rename_triage    TEXT;
  v_key_src32        TEXT;
  v_key_thread       TEXT;
  v_key_document         UUID;
  v_key_email_document   UUID;
  v_document_id          UUID;
  v_tok_1            BYTEA := sha256('u7-invite-token-1'::bytea);
  v_tok_conflict     BYTEA := sha256('u7-invite-conflict'::bytea);
  v_tok_expired      BYTEA := sha256('u7-invite-expired'::bytea);
  v_tok_revoke       BYTEA := sha256('u7-invite-revoke'::bytea);
  v_tok_disabled_c   BYTEA := sha256('u7-invite-disabled-creator'::bytea);
  v_tok_pinned       BYTEA := sha256('u7-invite-pinned'::bytea);
  v_who_uid          UUID;
  v_who_user         TEXT;
  v_who_spaces       TEXT[];
  v_who_scopes       TEXT[];
  v_cnt              INTEGER;
  v_bool             BOOLEAN;
  v_text             TEXT;
  v_cols             TEXT[];
  v_sqlstate         TEXT;
  v_detail           TEXT;
  v_blocked          BOOLEAN;
  v_tva              TIMESTAMPTZ;
  v_tva_2            TIMESTAMPTZ;
  v_email            TEXT;
  v_email_verified   BOOLEAN;
  v_last_login       TIMESTAMPTZ;
  v_redeem_uid       UUID;
  v_redeem_user      TEXT;
  v_redeem_display   TEXT;
  v_prov_uid         UUID;
  v_prov_uid_2       UUID;
  v_prov_user        TEXT;
  v_prov_display     TEXT;
  v_prov_enabled     BOOLEAN;
  v_prov_created     BOOLEAN;
  v_user_cnt_pre     INTEGER;
  v_user_cnt_post    INTEGER;
  v_vault_document_c     UUID;
BEGIN
  -- Verify context.users.tokens_valid_after defaults to '-infinity' (NOT NULL)
  SELECT tokens_valid_after INTO v_tva FROM context.users WHERE id = v_owner1_uid;
  IF v_tva <> '-infinity'::TIMESTAMPTZ THEN
    RAISE EXCEPTION 'FAIL: default tokens_valid_after expected -infinity, got %', v_tva;
  END IF;

  -- Seed one private document + secret + file as u7_owner1 so empty/invalid-GUC probes prove non-empty tables return 0 rows
  SET LOCAL ROLE myctx_vault;
  PERFORM pg_catalog.set_config('myctx.user_id', v_owner1_uid::text, true);
  PERFORM pg_catalog.set_config('myctx.scopes', 'console:full', true);
  PERFORM pg_catalog.set_config('myctx.actor', 'suite-07', true);

  INSERT INTO context.circles (name, description, auto_co_own)
  VALUES ('u7_circle_a', 'Circle A owned by owner1', FALSE),
         ('u7_circle_b', 'Circle B owned by owner1', FALSE),
         ('u7_archived', 'Archived circle', FALSE);
  UPDATE context.circles SET archived_at = now() WHERE name = 'u7_archived';

  INSERT INTO context.documents (space, title, body, tags)
  VALUES ('u7_owner1', 'Owner1 Vaulted Doc', 'Sensitive doc', ARRAY['owner'])
  RETURNING id INTO v_document_id;

  INSERT INTO vault.secrets (document_id, data)
  VALUES (v_document_id, '{"code":"SECRET-777"}'::jsonb);

  INSERT INTO vault.files (document_id, filename, mime_type, data)
  VALUES (v_document_id, 'secret.pdf', 'application/pdf', decode('255044462d312e34', 'hex'));

  -- Share document with u7_member so we can test scoped vault RLS
  INSERT INTO context.document_members (document_id, user_id, role)
  VALUES (v_document_id, v_member_uid, 'owner');

  -- Have u7_member create a private circle u7_member_circle
  RESET ROLE;
  SET LOCAL ROLE myctx_user;
  PERFORM pg_catalog.set_config('myctx.user_id', v_member_uid::text, true);
  PERFORM pg_catalog.set_config('myctx.scopes', 'context:read,context:write,sharing:write', true);
  INSERT INTO context.circles (name, description) VALUES ('u7_member_circle', 'Owned by member only');

  -- Verify context.user_directory works for active user with context:read and exposes ONLY non-privileged columns
  SELECT ARRAY_AGG(column_name::text ORDER BY ordinal_position)
  INTO v_cols
  FROM information_schema.columns
  WHERE table_schema = 'context' AND table_name = 'user_directory';
  IF v_cols <> ARRAY['id', 'username', 'display_name', 'enabled'] THEN
    RAISE EXCEPTION 'FAIL: context.user_directory columns mismatch: %', v_cols;
  END IF;

  SELECT count(*) INTO v_cnt FROM context.user_directory WHERE id = v_owner1_uid AND username = 'u7_owner1';
  IF v_cnt <> 1 THEN
    RAISE EXCEPTION 'FAIL: active user could not read context.user_directory';
  END IF;

  -- ==========================================================================
  -- 1. Empty, Invalid & Non-Existent myctx.user_id GUC Fail-Closed RLS
  --    (even when myctx.scopes = 'console:full'!)
  -- ==========================================================================
  FOREACH v_text IN ARRAY ARRAY['', '   ', 'not-a-valid-uuid', 'u7_owner1'] LOOP
    RESET ROLE;
    PERFORM pg_catalog.set_config('myctx.user_id', v_text, true);
    PERFORM pg_catalog.set_config('myctx.scopes', 'console:full', true);
    SET LOCAL ROLE myctx_user;

    IF context.acting_user_id() IS NOT NULL THEN
      RAISE EXCEPTION 'FAIL: acting_user_id() should be NULL for GUC %, got %', v_text, context.acting_user_id();
    END IF;
    IF context.acting_user() IS NOT NULL THEN
      RAISE EXCEPTION 'FAIL: acting_user() should be NULL for GUC %, got %', v_text, context.acting_user();
    END IF;

    SELECT user_id, username, allowed_spaces, active_scopes
    INTO v_who_uid, v_who_user, v_who_spaces, v_who_scopes
    FROM context.whoami();
    IF v_who_uid IS NOT NULL OR v_who_user IS NOT NULL OR v_who_spaces <> '{}'::TEXT[] OR v_who_scopes <> '{}'::TEXT[] THEN
      RAISE EXCEPTION 'FAIL: invalid-GUC (%) whoami() unexpected: uid=% user=% spaces=% scopes=%',
        v_text, v_who_uid, v_who_user, v_who_spaces, v_who_scopes;
    END IF;

    SELECT count(*) INTO v_cnt FROM context.documents;
    IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: invalid-GUC (%) saw % context.documents', v_text, v_cnt; END IF;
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
      INSERT INTO context.documents (space, title) VALUES ('u7_owner1', 'Sneaky invalid GUC');
    EXCEPTION WHEN insufficient_privilege THEN
      v_blocked := TRUE;
    END;
    IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: invalid-GUC (%) INSERT into context.documents succeeded', v_text; END IF;

    -- Repeat under myctx_vault
    RESET ROLE;
    SET LOCAL ROLE myctx_vault;
    SELECT count(*) INTO v_cnt FROM vault.secrets;
    IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: invalid-GUC (%) saw % vault.secrets', v_text, v_cnt; END IF;
    SELECT count(*) INTO v_cnt FROM vault.files;
    IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: invalid-GUC (%) saw % vault.files', v_text, v_cnt; END IF;
    SELECT count(*) INTO v_cnt FROM vault.secret_versions;
    IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: invalid-GUC (%) saw % vault.secret_versions', v_text, v_cnt; END IF;
  END LOOP;

  -- Non-existent valid UUID GUC fails closed across reads & writes (42501/user_disabled)
  RESET ROLE;
  SET LOCAL ROLE myctx_user;
  PERFORM pg_catalog.set_config('myctx.user_id', '00000000-0000-7000-8000-000000000000', true);
  PERFORM pg_catalog.set_config('myctx.scopes', 'console:full', true);

  IF context.acting_user() IS NOT NULL THEN
    RAISE EXCEPTION 'FAIL: nonexistent UUID returned non-null acting_user()';
  END IF;
  SELECT count(*) INTO v_cnt FROM context.user_directory;
  IF v_cnt <> 0 THEN
    RAISE EXCEPTION 'FAIL: nonexistent UUID saw % context.user_directory rows', v_cnt;
  END IF;

  v_sqlstate := NULL; v_detail := NULL;
  BEGIN
    INSERT INTO context.documents (space, title) VALUES ('u7_ghost_nonexistent', 'Orphan attempt');
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS v_sqlstate = RETURNED_SQLSTATE, v_detail = PG_EXCEPTION_DETAIL;
  END;
  IF v_sqlstate IS DISTINCT FROM '42501' OR v_detail IS DISTINCT FROM 'user_disabled' THEN
    RAISE EXCEPTION 'FAIL: nonexistent UUID INSERT expected 42501/user_disabled, got %/%', v_sqlstate, v_detail;
  END IF;
  PERFORM pg_catalog.set_config('myctx.user_id', '', true);
  PERFORM pg_catalog.set_config('myctx.scopes', '', true);

  -- ==========================================================================
  -- 2. myctx_mcp Firewall: ZERO USAGE on context/vault + SELECT ONLY on mcp.users_ro
  -- ==========================================================================
  RESET ROLE;
  IF pg_catalog.has_function_privilege('myctx_mcp', 'context.search(TEXT, TEXT, TEXT[], BOOLEAN, INTEGER)', 'EXECUTE') THEN
    RAISE EXCEPTION 'FAIL: myctx_mcp has EXECUTE on context.search';
  END IF;

  SET LOCAL SESSION AUTHORIZATION myctx_mcp;

  IF pg_catalog.has_schema_privilege(current_user, 'context', 'USAGE') THEN
    RAISE EXCEPTION 'FAIL: myctx_mcp has USAGE on schema context';
  END IF;
  IF pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE') THEN
    RAISE EXCEPTION 'FAIL: myctx_mcp has USAGE on schema vault';
  END IF;

  v_blocked := FALSE;
  BEGIN
    PERFORM * FROM context.search('owner');
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: myctx_mcp executed context.search without schema USAGE';
  END IF;
  IF pg_catalog.has_table_privilege(current_user, 'mcp.users_ro', 'INSERT')
     OR pg_catalog.has_table_privilege(current_user, 'mcp.users_ro', 'UPDATE')
     OR pg_catalog.has_table_privilege(current_user, 'mcp.users_ro', 'DELETE')
     OR NOT pg_catalog.has_table_privilege(current_user, 'mcp.users_ro', 'SELECT') THEN
    RAISE EXCEPTION 'FAIL: myctx_mcp must have SELECT ONLY on mcp.users_ro';
  END IF;

  SELECT count(*) INTO v_cnt
  FROM mcp.users_ro
  WHERE user_id = v_owner1_uid AND username = 'u7_owner1' AND enabled AND merged_into_user_id IS NULL;
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: myctx_mcp could not read u7_owner1 from mcp.users_ro'; END IF;

  -- ==========================================================================
  -- 3. Vault Defense-in-Depth: Schema Layer (myctx_user) + Scope Layer (AS RESTRICTIVE)
  -- ==========================================================================
  RESET SESSION AUTHORIZATION;
  SET LOCAL ROLE myctx_user;
  PERFORM pg_catalog.set_config('myctx.user_id', v_member_uid::text, true);
  PERFORM pg_catalog.set_config('myctx.scopes', 'context:read,context:write,sharing:write', true);

  -- Layer 1: plan-time 42501 on vault.* for myctx_user
  IF pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE') THEN
    RAISE EXCEPTION 'FAIL: myctx_user has USAGE on vault';
  END IF;
  v_blocked := FALSE;
  BEGIN
    PERFORM count(*) FROM vault.secrets;
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: myctx_user read vault.secrets'; END IF;

  -- Vault space move guard blocks non-vault co-owner from moving document with vault attachments (42501/vault_access_denied)
  v_sqlstate := NULL; v_detail := NULL;
  BEGIN
    UPDATE context.documents SET space = 'u7_member' WHERE id = v_document_id;
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS v_sqlstate = RETURNED_SQLSTATE, v_detail = PG_EXCEPTION_DETAIL;
  END;
  IF v_sqlstate IS DISTINCT FROM '42501' OR v_detail IS DISTINCT FROM 'vault_access_denied' THEN
    RAISE EXCEPTION 'FAIL: non-vault space move expected 42501/vault_access_denied, got %/%', v_sqlstate, v_detail;
  END IF;

  -- Non-vault circle owner removing a member who owns a vaulted document in that circle MUST SUCCEED
  -- (nested trigger space sync runs at pg_trigger_depth() >= 2 and never expands vault access).
  INSERT INTO context.circle_members (circle, user_id, role)
  VALUES ('u7_member_circle', v_vaulted_uid, 'write');

  RESET ROLE;
  SET LOCAL ROLE myctx_vault;
  PERFORM pg_catalog.set_config('myctx.user_id', v_vaulted_uid::text, true);
  PERFORM pg_catalog.set_config('myctx.scopes', 'console:full', true);
  INSERT INTO context.documents (space, title, body)
  VALUES ('u7_member_circle', 'Vaulted Circle Doc', 'Owned by vaulted user')
  RETURNING id INTO v_vault_document_c;
  INSERT INTO vault.secrets (document_id, data)
  VALUES (v_vault_document_c, '{"pin":"9999"}'::jsonb);

  RESET ROLE;
  SET LOCAL ROLE myctx_user;
  PERFORM pg_catalog.set_config('myctx.user_id', v_member_uid::text, true);
  PERFORM pg_catalog.set_config('myctx.scopes', 'context:read,context:write,sharing:write', true);
  DELETE FROM context.circle_members
  WHERE circle = 'u7_member_circle' AND user_id = v_vaulted_uid;

  RESET ROLE;
  SELECT space INTO v_text FROM context.documents WHERE id = v_vault_document_c;
  IF v_text <> 'u7_vaulted' THEN
    RAISE EXCEPTION 'FAIL: detached vaulted circle document expected space=u7_vaulted, got %', v_text;
  END IF;

  -- Layer 2: Belt-and-suspenders scope RLS even if myctx_vault role is used WITHOUT vault:read!
  SET LOCAL ROLE myctx_vault;
  PERFORM pg_catalog.set_config('myctx.user_id', v_member_uid::text, true);
  PERFORM pg_catalog.set_config('myctx.scopes', 'context:read,context:write', true);

  SELECT count(*) INTO v_cnt FROM vault.secrets WHERE document_id = v_document_id;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: scope RLS leaked vault.secrets without vault:read'; END IF;
  SELECT count(*) INTO v_cnt FROM vault.files WHERE document_id = v_document_id;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: scope RLS leaked vault.files without vault:read'; END IF;
  SELECT count(*) INTO v_cnt FROM vault.secret_versions WHERE document_id = v_document_id;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: scope RLS leaked vault.secret_versions without vault:read'; END IF;

  v_blocked := FALSE;
  BEGIN
    PERFORM vault.log_secret_read(v_document_id, 1, 'u7_owner1', ARRAY['code']);
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: vault.log_secret_read succeeded without vault:read'; END IF;

  -- ==========================================================================
  -- 4. User Lifecycle, Audit Privacy, Collision Guard, Immutable user_id & Rename
  -- ==========================================================================
  RESET ROLE;
  PERFORM pg_catalog.set_config('myctx.user_id', '', true);
  PERFORM pg_catalog.set_config('myctx.scopes', '', true);
  PERFORM pg_catalog.set_config('myctx.reason', 'offline cli add user', true);

  INSERT INTO context.users (username, display_name, enabled)
  VALUES ('  U7_Newbie  ', '  New Kid  ', TRUE)
  RETURNING id INTO v_newbie_uid;

  INSERT INTO context.users (username, display_name, enabled)
  VALUES ('u7_disabled_creator', 'Disabled Creator', FALSE)
  RETURNING id INTO v_disabled_c_uid;

  -- Verify context.users audit_log row has no is_admin / can_access_vault keys and includes merged_into_user_id
  SELECT count(*) INTO v_cnt FROM context.audit_log
  WHERE table_name = 'context.users'
    AND action = 'INSERT'
    AND space = 'u7_newbie'
    AND new_data->>'user_id' = v_newbie_uid::text
    AND NOT (new_data ? 'is_admin')
    AND NOT (new_data ? 'can_access_vault')
    AND (new_data ? 'merged_into_user_id');
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: context.users INSERT audit_log row mismatch'; END IF;

  -- Verify user_exists() and resolve_user_id()
  IF NOT context.user_exists('u7_newbie') OR context.user_exists('u7_does_not_exist') THEN
    RAISE EXCEPTION 'FAIL: context.user_exists() mismatch';
  END IF;
  IF context.resolve_user_id('  U7_Newbie  ') <> v_newbie_uid OR context.resolve_user_id('u7_does_not_exist') IS NOT NULL THEN
    RAISE EXCEPTION 'FAIL: context.resolve_user_id() mismatch';
  END IF;

  -- Verify another user CANNOT see u7_newbie's context.users audit_log row (zero runtime admin!)
  SET LOCAL ROLE myctx_vault;
  PERFORM pg_catalog.set_config('myctx.user_id', v_owner1_uid::text, true);
  PERFORM pg_catalog.set_config('myctx.scopes', 'console:full', true);
  SELECT count(*) INTO v_cnt FROM context.audit_log WHERE table_name = 'context.users' AND space = 'u7_newbie';
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: another user saw u7_newbie context.users audit row'; END IF;

  -- Target user CAN see own context.users audit row under console:full (and NOT under context:read alone)
  PERFORM pg_catalog.set_config('myctx.user_id', v_newbie_uid::text, true);
  PERFORM pg_catalog.set_config('myctx.scopes', 'context:read', true);
  SELECT count(*) INTO v_cnt FROM context.audit_log WHERE table_name = 'context.users' AND space = 'u7_newbie';
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: context:read alone saw context.users audit row'; END IF;

  PERFORM pg_catalog.set_config('myctx.scopes', 'console:full', true);
  SELECT count(*) INTO v_cnt FROM context.audit_log WHERE table_name = 'context.users' AND space = 'u7_newbie';
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: target user with console:full could not see own context.users audit row'; END IF;

  SELECT document_title INTO v_text FROM context.recent_changes
  WHERE table_name = 'context.users' AND space = 'u7_newbie' LIMIT 1;
  IF v_text <> 'user:u7_newbie' THEN
    RAISE EXCEPTION 'FAIL: recent_changes document_title expected user:u7_newbie, got %', v_text;
  END IF;

  -- 4b. Bidirectional users <-> circles collision guard & reserved names
  PERFORM pg_catalog.set_config('myctx.user_id', v_owner1_uid::text, true);
  PERFORM pg_catalog.set_config('myctx.scopes', 'console:full', true);

  v_sqlstate := NULL; v_detail := NULL;
  BEGIN
    INSERT INTO context.circles (name, description) VALUES ('u7_newbie', 'Collision circle');
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS v_sqlstate = RETURNED_SQLSTATE, v_detail = PG_EXCEPTION_DETAIL;
  END;
  IF v_sqlstate IS DISTINCT FROM '23514' OR v_detail IS DISTINCT FROM 'circle_name_reserved' THEN
    RAISE EXCEPTION 'FAIL: circle colliding with user expected 23514/circle_name_reserved, got %/%', v_sqlstate, v_detail;
  END IF;

  RESET ROLE;
  PERFORM pg_catalog.set_config('myctx.user_id', '', true);

  v_sqlstate := NULL; v_detail := NULL;
  BEGIN
    INSERT INTO context.users (username, display_name) VALUES ('u7_circle_a', 'Collision user');
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS v_sqlstate = RETURNED_SQLSTATE, v_detail = PG_EXCEPTION_DETAIL;
  END;
  IF v_sqlstate IS DISTINCT FROM '23514' OR v_detail IS DISTINCT FROM 'username_conflicts_with_circle' THEN
    RAISE EXCEPTION 'FAIL: user colliding with circle expected 23514/username_conflicts_with_circle, got %/%', v_sqlstate, v_detail;
  END IF;

  FOREACH v_text IN ARRAY ARRAY['myctx_app', 'myctx_user', 'myctx_vault', 'pg_monitor', 'space_family', 'public'] LOOP
    v_blocked := FALSE;
    BEGIN
      INSERT INTO context.users (username, display_name) VALUES (v_text, 'Reserved');
    EXCEPTION WHEN check_violation THEN
      v_blocked := TRUE;
    END;
    IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: reserved username % was allowed', v_text; END IF;
  END LOOP;

  -- 4c. Immutable user_id & self-merge CHECK guard
  INSERT INTO mcp.user_identities (issuer, subject, user_id, email, email_verified)
  VALUES ('https://id.example.com', 'sub-owner2', v_owner2_uid, 'owner2@example.com', TRUE);

  v_sqlstate := NULL; v_detail := NULL;
  BEGIN
    UPDATE context.users SET id = uuidv7() WHERE id = v_newbie_uid;
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS v_sqlstate = RETURNED_SQLSTATE, v_detail = PG_EXCEPTION_DETAIL;
  END;
  IF v_sqlstate IS DISTINCT FROM '23514' OR v_detail IS DISTINCT FROM 'user_id_immutable' THEN
    RAISE EXCEPTION 'FAIL: user id mutation expected 23514/user_id_immutable, got %/%', v_sqlstate, v_detail;
  END IF;

  v_blocked := FALSE;
  BEGIN
    UPDATE context.users SET merged_into_user_id = v_newbie_uid WHERE id = v_newbie_uid;
  EXCEPTION WHEN check_violation THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: self-merge merged_into_user_id was allowed'; END IF;

  -- 4d. Username Rename: Preserves ALL UUIDv7 Relations, AAD Owner & Syncs Personal Space
  INSERT INTO context.users (username, display_name, enabled)
  VALUES ('u7_rename_src', 'Rename Me', TRUE)
  RETURNING id INTO v_rename_uid;

  INSERT INTO context.circle_members (circle, user_id, role, invited_by)
  VALUES ('u7_circle_a', v_rename_uid, 'write', 'u7_owner1');

  SET LOCAL ROLE myctx_vault;
  PERFORM pg_catalog.set_config('myctx.user_id', v_rename_uid::text, true);
  PERFORM pg_catalog.set_config('myctx.scopes', 'console:full', true);
  INSERT INTO context.documents (space, title, body, tags)
  VALUES ('u7_rename_src', 'Rename Vaulted Note', 'Original body before rename', ARRAY['rename'])
  RETURNING id INTO v_rename_document_id;
  INSERT INTO vault.secrets (document_id, data)
  VALUES (v_rename_document_id, '{"token":"RENAME-SECRET"}'::jsonb);
  INSERT INTO vault.files (document_id, filename, mime_type, data)
  VALUES (v_rename_document_id, 'doc.pdf', 'application/pdf', decode('255044462d312e34', 'hex'));

  RESET ROLE;
  PERFORM pg_catalog.set_config('myctx.user_id', '', true);
  INSERT INTO mcp.user_identities (issuer, subject, user_id, email, email_verified)
  VALUES ('https://id.example.com', 'sub-rename', v_rename_uid, 'rename@example.com', TRUE);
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

  -- Rename colliding with circle fails 23514/username_conflicts_with_circle
  v_sqlstate := NULL; v_detail := NULL;
  BEGIN
    UPDATE context.users SET username = 'u7_circle_a' WHERE id = v_rename_uid;
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS v_sqlstate = RETURNED_SQLSTATE, v_detail = PG_EXCEPTION_DETAIL;
  END;
  IF v_sqlstate IS DISTINCT FROM '23514' OR v_detail IS DISTINCT FROM 'username_conflicts_with_circle' THEN
    RAISE EXCEPTION 'FAIL: rename colliding with circle expected 23514/username_conflicts_with_circle, got %/%', v_sqlstate, v_detail;
  END IF;

  -- Valid offline rename succeeds and syncs personal space (even with vaulted documents!)
  UPDATE context.users SET username = '  U7_Rename_Dst  ' WHERE id = v_rename_uid;

  SET LOCAL ROLE myctx_vault;
  PERFORM pg_catalog.set_config('myctx.user_id', v_rename_uid::text, true);
  PERFORM pg_catalog.set_config('myctx.scopes', 'console:full', true);

  SELECT user_id, username, allowed_spaces
  INTO v_who_uid, v_who_user, v_who_spaces
  FROM context.whoami();
  IF v_who_uid <> v_rename_uid
     OR v_who_user <> 'u7_rename_dst'
     OR v_who_spaces <> ARRAY['u7_circle_a', 'u7_rename_dst'] THEN
    RAISE EXCEPTION 'FAIL: post-rename whoami unexpected: uid=% user=% spaces=%', v_who_uid, v_who_user, v_who_spaces;
  END IF;

  SELECT count(*) INTO v_cnt FROM context.documents WHERE id = v_rename_document_id AND space = 'u7_rename_dst';
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: personal document space did not update to u7_rename_dst'; END IF;
  SELECT count(*) INTO v_cnt FROM context.document_versions WHERE document_id = v_rename_document_id AND space = 'u7_rename_dst' AND body = 'Original body before rename';
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: post-rename document_versions missing or redacted'; END IF;
  SELECT count(*) INTO v_cnt FROM vault.secrets WHERE document_id = v_rename_document_id;
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: renamed user lost vault.secrets access'; END IF;
  SELECT count(*) INTO v_cnt FROM vault.files WHERE document_id = v_rename_document_id;
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: renamed user lost vault.files access'; END IF;
  SELECT count(*) INTO v_cnt FROM context.audit_log WHERE table_name = 'context.users';
  IF v_cnt <> 2 THEN RAISE EXCEPTION 'FAIL: renamed user expected 2 own context.users audit rows, got %', v_cnt; END IF;

  RESET ROLE;
  PERFORM pg_catalog.set_config('myctx.user_id', '', true);
  SELECT count(*) INTO v_cnt FROM ingest.sources WHERE id = v_rename_src_id AND owner_user_id = v_rename_uid AND aad_owner = 'u7_rename_src';
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: ingest.sources owner_user_id or aad_owner corrupted after rename'; END IF;
  SELECT count(*) INTO v_cnt FROM ingest.email_triage WHERE owner_user_id = v_rename_uid AND source_id = v_rename_src_id;
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: ingest.email_triage row lost after rename'; END IF;

  -- 4e. Importer-format external_key is reserved for the source owner (trg_documents_source_key_guard).
  --     Placed after the rename because the guard follows the user id, not the username.
  v_key_src32 := replace(v_rename_src_id::text, '-', '');
  v_key_thread := 'thread:' || v_key_src32 || ':0123456789abcdef01234567';

  SET LOCAL ROLE myctx_user;
  PERFORM pg_catalog.set_config('myctx.user_id', v_rename_uid::text, true);
  PERFORM pg_catalog.set_config('myctx.scopes', 'context:read,context:write,sharing:write', true);
  INSERT INTO context.circles (name, description, auto_co_own) VALUES ('u7_key_circle', 'Shared imports', TRUE);
  INSERT INTO context.circle_members (circle, user_id, role) VALUES ('u7_key_circle', v_member_uid, 'owner');

  -- The source owner sets each key form
  INSERT INTO context.documents (space, title, external_key)
  VALUES ('u7_key_circle', 'Imported thread', v_key_thread) RETURNING id INTO v_key_document;
  INSERT INTO context.documents (space, title, external_key)
  VALUES ('u7_key_circle', 'Imported email', v_rename_triage) RETURNING id INTO v_key_email_document;
  INSERT INTO context.documents (space, title, external_key)
  VALUES ('u7_rename_dst', 'Imported paperless', 'paperless:' || v_key_src32 || ':1');

  -- Another writer can still edit a keyed record (save_document writes the key back unchanged) and clear the key
  PERFORM pg_catalog.set_config('myctx.user_id', v_member_uid::text, true);
  UPDATE context.documents SET title = 'Edited by member', external_key = COALESCE(v_key_thread, external_key) WHERE id = v_key_document;
  IF NOT FOUND THEN RAISE EXCEPTION 'FAIL: co-owner could not edit a keyed record with its key unchanged'; END IF;
  UPDATE context.documents SET external_key = NULL WHERE id = v_key_email_document;
  IF NOT FOUND THEN RAISE EXCEPTION 'FAIL: co-owner could not clear an importer key'; END IF;

  -- ...but cannot set one. The first statement is the reported attack: a planted record that the
  -- owner's next thread import would match and fill.
  FOREACH v_text IN ARRAY ARRAY[
    format('INSERT INTO context.documents (space, title, body, external_key) VALUES (''u7_member'', ''Planted'', %L, %L)',
           '- **Message-Keys:** email:' || v_key_src32 || ':000000000000000000000000', v_key_thread),
    format('INSERT INTO context.documents (space, title, external_key) VALUES (''u7_member'', ''Planted'', %L)', v_rename_triage),
    -- padded: trg_documents_before_write trims the key, so the guard must fire after it
    format('INSERT INTO context.documents (space, title, external_key) VALUES (''u7_member'', ''Planted'', %L)', '  ' || v_key_thread),
    format('INSERT INTO context.documents (space, title, external_key) VALUES (''u7_member'', ''Planted'', %L)',
           'paperless:' || v_key_src32 || ':2'),
    -- no such source
    format('INSERT INTO context.documents (space, title, external_key) VALUES (''u7_member'', ''Planted'', %L)',
           'thread:' || md5('u7-no-such-source') || ':0123456789abcdef01234567'),
    -- upsert onto the owner's record: the guard fires before the conflict is resolved
    format('INSERT INTO context.documents (space, title, external_key) VALUES (''u7_key_circle'', ''Upserted'', %L)
            ON CONFLICT (space, external_key) WHERE external_key IS NOT NULL AND archived_at IS NULL
            DO UPDATE SET title = EXCLUDED.title', v_key_thread),
    format('UPDATE context.documents SET external_key = %L WHERE id = %L', v_rename_triage, v_key_email_document)
  ] LOOP
    v_sqlstate := NULL; v_detail := NULL;
    BEGIN
      EXECUTE v_text;
    EXCEPTION WHEN OTHERS THEN
      GET STACKED DIAGNOSTICS v_sqlstate = RETURNED_SQLSTATE, v_detail = PG_EXCEPTION_DETAIL;
    END;
    IF v_sqlstate IS DISTINCT FROM '42501' OR v_detail IS DISTINCT FROM 'source_key_reserved' THEN
      RAISE EXCEPTION 'FAIL: non-owner importer key expected 42501/source_key_reserved, got %/% for: %', v_sqlstate, v_detail, v_text;
    END IF;
  END LOOP;

  -- Unlink by a circle owner who is not the source owner, while the fallback space already holds
  -- the same key: the ':detached:' rename is a nested trigger write and must not be refused.
  PERFORM pg_catalog.set_config('myctx.user_id', v_rename_uid::text, true);
  INSERT INTO context.documents (space, title, external_key) VALUES ('u7_rename_dst', 'Personal twin', v_key_thread);
  PERFORM pg_catalog.set_config('myctx.user_id', v_member_uid::text, true);
  DELETE FROM context.document_circles WHERE document_id = v_key_document AND circle = 'u7_key_circle';
  IF NOT FOUND THEN RAISE EXCEPTION 'FAIL: circle owner could not unlink a keyed record'; END IF;

  RESET ROLE;
  PERFORM pg_catalog.set_config('myctx.user_id', '', true);
  SELECT count(*) INTO v_cnt FROM context.documents
  WHERE id = v_key_document AND space = 'u7_rename_dst' AND external_key LIKE v_key_thread || ':detached:%';
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: unlinked keyed record was not moved and renamed with :detached:'; END IF;

  -- ==========================================================================
  -- 5. Invites: Single-Use Redemption, allowed_issuer, expected_email,
  --    Starter Circles Non-Downgrade, Cross-User Conflict Rollback & Touch/BCL
  -- ==========================================================================
  -- Make u7_newbie ALREADY an owner of u7_circle_a to verify redeem_invite NEVER downgrades existing owner!
  INSERT INTO context.circle_members (circle, user_id, role, invited_by)
  VALUES ('u7_circle_a', v_newbie_uid, 'owner', 'u7_owner1');

  INSERT INTO mcp.user_invites (token_hash, user_id, created_by, created_by_user_id, starter_circles, expires_at, revoked_at)
  VALUES (v_tok_revoke, v_newbie_uid, 'u7_owner1', v_owner1_uid, '{}', now() + interval '1 hour', now());

  INSERT INTO mcp.user_invites (token_hash, user_id, created_by, created_by_user_id, starter_circles, expires_at)
  VALUES
    (v_tok_1,          v_newbie_uid,  'u7_owner1',           v_owner1_uid,     ARRAY['u7_circle_b', 'u7_circle_a'], now() + interval '1 hour'),
    (v_tok_conflict,   v_vaulted_uid, 'u7_owner1',           v_owner1_uid,     '{}',                                now() + interval '1 hour'),
    (v_tok_expired,    v_vaulted_uid, 'u7_owner1',           v_owner1_uid,     '{}',                                now() - interval '1 minute'),
    (v_tok_disabled_c, v_vaulted_uid, 'u7_disabled_creator', v_disabled_c_uid, ARRAY['u7_circle_a'],                now() + interval '1 hour');

  INSERT INTO mcp.user_invites (
    token_hash, user_id, created_by, created_by_user_id, starter_circles, expires_at,
    allowed_issuer, expected_email
  )
  VALUES (
    v_tok_pinned, v_vaulted_uid, 'u7_owner1', v_owner1_uid, '{}', now() + interval '1 hour',
    'https://pinned.example.com', 'Expected@Example.COM'
  );

  -- Switch to myctx_mcp for mcp.redeem_invite, mcp.touch_identity_login, mcp.advance_identity_tokens_valid_after
  PERFORM pg_catalog.set_config('myctx.user_id', '', true);
  PERFORM pg_catalog.set_config('myctx.scopes', '', true);
  SET LOCAL SESSION AUTHORIZATION myctx_mcp;

  -- Reject invalid metadata before consuming the invite. The valid redemption below must still work.
  BEGIN
    PERFORM * FROM mcp.redeem_invite(v_tok_pinned, 'https://pinned.example.com', 'sub-pin',
      repeat('x', 309) || '@example.com', TRUE);
    RAISE EXCEPTION 'FAIL: accepted oversized email';
  EXCEPTION WHEN invalid_parameter_value THEN
    IF SQLERRM <> 'Invalid email' THEN RAISE; END IF;
  END;
  BEGIN
    PERFORM * FROM mcp.redeem_invite(v_tok_pinned, 'https://pinned.example.com', 'sub-pin',
      E'bad\nname@example.com', TRUE);
    RAISE EXCEPTION 'FAIL: accepted multiline email';
  EXCEPTION WHEN invalid_parameter_value THEN
    IF SQLERRM <> 'Invalid email' THEN RAISE; END IF;
  END;

  -- Revoked and expired invites fail with 23514/invite_invalid_or_expired
  v_sqlstate := NULL; v_detail := NULL;
  BEGIN
    PERFORM * FROM mcp.redeem_invite(v_tok_revoke, 'https://id.example.com', 'sub-newbie', 'newbie@example.com', TRUE);
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS v_sqlstate = RETURNED_SQLSTATE, v_detail = PG_EXCEPTION_DETAIL;
  END;
  IF v_sqlstate IS DISTINCT FROM '23514' OR v_detail IS DISTINCT FROM 'invite_invalid_or_expired' THEN
    RAISE EXCEPTION 'FAIL: revoked invite expected 23514/invite_invalid_or_expired, got %/%', v_sqlstate, v_detail;
  END IF;

  v_sqlstate := NULL; v_detail := NULL;
  BEGIN
    PERFORM * FROM mcp.redeem_invite(v_tok_expired, 'https://id.example.com', 'sub-vaulted', 'vaulted@example.com', TRUE);
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS v_sqlstate = RETURNED_SQLSTATE, v_detail = PG_EXCEPTION_DETAIL;
  END;
  IF v_sqlstate IS DISTINCT FROM '23514' OR v_detail IS DISTINCT FROM 'invite_invalid_or_expired' THEN
    RAISE EXCEPTION 'FAIL: expired invite expected 23514/invite_invalid_or_expired, got %/%', v_sqlstate, v_detail;
  END IF;

  -- allowed_issuer mismatch -> 42501/invite_issuer_mismatch
  v_sqlstate := NULL; v_detail := NULL;
  BEGIN
    PERFORM * FROM mcp.redeem_invite(v_tok_pinned, 'https://other.example.com', 'sub-pin', 'expected@example.com', TRUE);
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS v_sqlstate = RETURNED_SQLSTATE, v_detail = PG_EXCEPTION_DETAIL;
  END;
  IF v_sqlstate IS DISTINCT FROM '42501' OR v_detail IS DISTINCT FROM 'invite_issuer_mismatch' THEN
    RAISE EXCEPTION 'FAIL: issuer mismatch expected 42501/invite_issuer_mismatch, got %/%', v_sqlstate, v_detail;
  END IF;

  -- expected_email unverified OR wrong address -> 42501/invite_email_mismatch
  v_sqlstate := NULL; v_detail := NULL;
  BEGIN
    PERFORM * FROM mcp.redeem_invite(v_tok_pinned, 'https://pinned.example.com', 'sub-pin', 'expected@example.com', FALSE);
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS v_sqlstate = RETURNED_SQLSTATE, v_detail = PG_EXCEPTION_DETAIL;
  END;
  IF v_sqlstate IS DISTINCT FROM '42501' OR v_detail IS DISTINCT FROM 'invite_email_mismatch' THEN
    RAISE EXCEPTION 'FAIL: unverified expected_email expected 42501/invite_email_mismatch, got %/%', v_sqlstate, v_detail;
  END IF;

  v_sqlstate := NULL; v_detail := NULL;
  BEGIN
    PERFORM * FROM mcp.redeem_invite(v_tok_pinned, 'https://pinned.example.com', 'sub-pin', 'wrong@example.com', TRUE);
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS v_sqlstate = RETURNED_SQLSTATE, v_detail = PG_EXCEPTION_DETAIL;
  END;
  IF v_sqlstate IS DISTINCT FROM '42501' OR v_detail IS DISTINCT FROM 'invite_email_mismatch' THEN
    RAISE EXCEPTION 'FAIL: wrong expected_email expected 42501/invite_email_mismatch, got %/%', v_sqlstate, v_detail;
  END IF;

  -- Matching issuer + case-insensitive verified email succeeds!
  SELECT user_id, username, display_name
  INTO v_redeem_uid, v_redeem_user, v_redeem_display
  FROM mcp.redeem_invite(v_tok_pinned, 'https://pinned.example.com', 'sub-pin', 'expected@example.com', TRUE);
  IF v_redeem_uid <> v_vaulted_uid OR v_redeem_user <> 'u7_vaulted' THEN
    RAISE EXCEPTION 'FAIL: pinned invite redemption mismatch';
  END IF;

  -- Invite from disabled creator does NOT grant starter_circles; unverified email is NOT stored!
  PERFORM * FROM mcp.redeem_invite(v_tok_disabled_c, 'https://id.example.com', 'sub-vaulted-2', 'unverified@example.com', FALSE);
  SELECT email, email_verified INTO v_email, v_email_verified
  FROM mcp.user_identities WHERE issuer = 'https://id.example.com' AND subject = 'sub-vaulted-2';
  IF v_email <> '' OR v_email_verified THEN
    RAISE EXCEPTION 'FAIL: redeem_invite stored unverified email (% / %)', v_email, v_email_verified;
  END IF;

  RESET SESSION AUTHORIZATION;
  SELECT count(*) INTO v_cnt FROM context.circle_members WHERE circle = 'u7_circle_a' AND user_id = v_vaulted_uid;
  IF v_cnt <> 0 THEN
    RAISE EXCEPTION 'FAIL: invite from disabled creator unexpectedly granted starter_circles';
  END IF;
  SET LOCAL SESSION AUTHORIZATION myctx_mcp;

  -- Cross-user identity conflict MUST fail 23505 AND leave invite unconsumed
  v_sqlstate := NULL; v_detail := NULL;
  BEGIN
    PERFORM * FROM mcp.redeem_invite(v_tok_conflict, 'https://id.example.com', 'sub-owner2', 'stolen@example.com', TRUE);
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS v_sqlstate = RETURNED_SQLSTATE, v_detail = PG_EXCEPTION_DETAIL;
  END;
  IF v_sqlstate IS DISTINCT FROM '23505' OR v_detail IS DISTINCT FROM 'identity_already_linked' THEN
    RAISE EXCEPTION 'FAIL: cross-user conflict expected 23505/identity_already_linked, got %/%', v_sqlstate, v_detail;
  END IF;

  SELECT count(*) INTO v_cnt FROM mcp.user_invites WHERE token_hash = v_tok_conflict AND redeemed_at IS NULL;
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: conflict rollback consumed v_tok_conflict'; END IF;

  SELECT user_id, username INTO v_redeem_uid, v_redeem_user
  FROM mcp.redeem_invite(v_tok_conflict, 'https://id.example.com', 'sub-vaulted', 'vaulted@example.com', TRUE);
  IF v_redeem_uid <> v_vaulted_uid OR v_redeem_user <> 'u7_vaulted' THEN
    RAISE EXCEPTION 'FAIL: unexpected redeem_invite result for u7_vaulted';
  END IF;

  -- Redeem v_tok_1 with a verified address exactly at the character limit,
  -- starter circles applied without downgrading existing owner, and myctx.user_id reset
  SELECT user_id, username INTO v_redeem_uid, v_redeem_user
  FROM mcp.redeem_invite(v_tok_1, 'https://id.example.com', 'sub-newbie', repeat('a', 308) || '@example.com', TRUE);
  IF v_redeem_uid <> v_newbie_uid OR v_redeem_user <> 'u7_newbie' THEN
    RAISE EXCEPTION 'FAIL: expected u7_newbie, got (%, %)', v_redeem_uid, v_redeem_user;
  END IF;
  IF NULLIF(btrim(COALESCE(pg_catalog.current_setting('myctx.user_id', true), '')), '') IS NOT NULL THEN
    RAISE EXCEPTION 'FAIL: mcp.redeem_invite leaked myctx.user_id GUC after return';
  END IF;
  SELECT email, email_verified INTO v_email, v_email_verified
  FROM mcp.user_identities WHERE issuer = 'https://id.example.com' AND subject = 'sub-newbie';
  IF v_email IS DISTINCT FROM (repeat('a', 308) || '@example.com') OR NOT v_email_verified THEN
    RAISE EXCEPTION 'FAIL: expected intact 320-char verified email, got len=% verified=%', char_length(v_email), v_email_verified;
  END IF;

  -- Single-use atomicity
  v_sqlstate := NULL; v_detail := NULL;
  BEGIN
    PERFORM * FROM mcp.redeem_invite(v_tok_1, 'https://id.example.com', 'sub-newbie', 'newbie@example.com', TRUE);
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS v_sqlstate = RETURNED_SQLSTATE, v_detail = PG_EXCEPTION_DETAIL;
  END;
  IF v_sqlstate IS DISTINCT FROM '23514' OR v_detail IS DISTINCT FROM 'invite_invalid_or_expired' THEN
    RAISE EXCEPTION 'FAIL: double redemption expected 23514/invite_invalid_or_expired, got %/%', v_sqlstate, v_detail;
  END IF;

  -- Verify starter circles & zero email/token_hash audit leaks
  RESET SESSION AUTHORIZATION;
  SELECT role INTO v_text FROM context.circle_members WHERE circle = 'u7_circle_a' AND user_id = v_newbie_uid;
  IF v_text <> 'owner' THEN RAISE EXCEPTION 'FAIL: redeem_invite downgraded existing circle owner to %', v_text; END IF;
  SELECT role INTO v_text FROM context.circle_members WHERE circle = 'u7_circle_b' AND user_id = v_newbie_uid;
  IF v_text <> 'write' THEN RAISE EXCEPTION 'FAIL: redeem_invite did not add u7_newbie to u7_circle_b as write'; END IF;

  SELECT count(*) INTO v_cnt FROM context.audit_log
  WHERE table_name IN ('mcp.user_invites', 'mcp.user_identities')
    AND (COALESCE(new_data::text, '') LIKE '%@example.com%' OR COALESCE(new_data::text, '') LIKE '%token_hash%');
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: sensitive email or token_hash leaked into audit_log'; END IF;

  -- Test mcp.touch_identity_login(TEXT, TEXT) and mcp.advance_identity_tokens_valid_after(TEXT, TEXT)
  SET LOCAL SESSION AUTHORIZATION myctx_mcp;
  PERFORM mcp.touch_identity_login('https://id.example.com', 'sub-vaulted');
  SELECT email, last_login_at INTO v_email, v_last_login
  FROM mcp.user_identities WHERE issuer = 'https://id.example.com' AND subject = 'sub-vaulted';
  IF v_email <> 'vaulted@example.com' OR v_last_login IS NULL THEN
    RAISE EXCEPTION 'FAIL: touch_identity_login did not preserve email or set last_login_at';
  END IF;

  SELECT mcp.advance_identity_tokens_valid_after('https://id.example.com', 'sub-vaulted') INTO v_tva;
  IF v_tva IS NULL THEN
    RAISE EXCEPTION 'FAIL: advance_identity_tokens_valid_after returned NULL for existing identity';
  END IF;
  SELECT mcp.advance_identity_tokens_valid_after('https://id.example.com', 'sub-vaulted') INTO v_tva_2;
  IF v_tva_2 < v_tva + interval '1 second' THEN
    RAISE EXCEPTION 'FAIL: same-second advance_identity_tokens_valid_after did not advance monotonically (% -> %)', v_tva, v_tva_2;
  END IF;
  IF mcp.advance_identity_tokens_valid_after('https://id.example.com', 'nonexistent-sub') IS NOT NULL THEN
    RAISE EXCEPTION 'FAIL: advance_identity_tokens_valid_after returned non-NULL for unknown subject';
  END IF;

  -- ==========================================================================
  -- 6. Self-Service context.revoke_my_sessions() (console:full required!)
  -- ==========================================================================
  INSERT INTO mcp.web_sessions (
    token_hash, user_id, identity_issuer, identity_subject,
    csrf_secret, authenticated_at, eligibility_checked_at, last_seen_at,
    idle_expires_at, absolute_expires_at
  )
  VALUES
    (sha256('u7-ws-1'::bytea), v_vaulted_uid, 'https://id.example.com', 'sub-vaulted', sha256('c1'::bytea), now(), now(), now(), now() + interval '7 days', now() + interval '30 days'),
    (sha256('u7-ws-2'::bytea), v_vaulted_uid, 'https://id.example.com', 'sub-vaulted', sha256('c2'::bytea), now(), now(), now(), now() + interval '7 days', now() + interval '30 days'),
    (sha256('u7-ws-3'::bytea), v_newbie_uid,  'https://id.example.com', 'sub-newbie',  sha256('c3'::bytea), now(), now(), now(), now() + interval '7 days', now() + interval '30 days');

  RESET SESSION AUTHORIZATION;
  SET LOCAL ROLE myctx_user;
  PERFORM pg_catalog.set_config('myctx.user_id', v_vaulted_uid::text, true);
  PERFORM pg_catalog.set_config('myctx.scopes', 'context:read,context:write', true);

  -- Without console:full -> 42501
  v_blocked := FALSE;
  BEGIN
    PERFORM context.revoke_my_sessions();
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: revoke_my_sessions succeeded without console:full';
  END IF;

  -- With console:full -> advances tokens_valid_after + revokes own web_sessions ONLY
  PERFORM pg_catalog.set_config('myctx.scopes', 'console:full', true);
  SELECT context.revoke_my_sessions() INTO v_tva;
  SELECT context.revoke_my_sessions() INTO v_tva_2;
  IF v_tva_2 < v_tva + interval '1 second' THEN
    RAISE EXCEPTION 'FAIL: repeated revoke_my_sessions did not advance monotonically (% -> %)', v_tva, v_tva_2;
  END IF;

  RESET ROLE;
  SELECT count(*) INTO v_cnt FROM mcp.web_sessions WHERE user_id = v_vaulted_uid AND revoked_at IS NULL;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: revoke_my_sessions left % active sessions for caller', v_cnt; END IF;
  SELECT count(*) INTO v_cnt FROM mcp.web_sessions WHERE user_id = v_newbie_uid AND revoked_at IS NULL;
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: revoke_my_sessions touched another user session'; END IF;

  -- Disable u7_newbie offline so we can test provision_oidc_user disabled guard
  UPDATE context.users SET enabled = FALSE WHERE id = v_newbie_uid;
  IF context.resolve_user_id('u7_newbie') IS NOT NULL OR context.user_exists('u7_newbie') THEN
    RAISE EXCEPTION 'FAIL: disabled u7_newbie still resolved via resolve_user_id()/user_exists()';
  END IF;

  -- ==========================================================================
  -- 7. mcp.provision_oidc_user: JIT Provisioning, Verified-Email Guard, Idempotency,
  --    Disabled Guard, Slug Collision & Reserved Prefixing, Role Firewall
  -- ==========================================================================
  PERFORM pg_catalog.set_config('myctx.user_id', '', true);
  PERFORM pg_catalog.set_config('myctx.scopes', '', true);
  PERFORM pg_catalog.set_config('myctx.actor', '', true);
  PERFORM pg_catalog.set_config('myctx.reason', '', true);

  SET LOCAL SESSION AUTHORIZATION myctx_mcp;

  -- 7a. Provision a new user with verified email and starter circles (active + archived + missing)
  SELECT user_id, username, display_name, enabled, created
  INTO v_prov_uid, v_prov_user, v_prov_display, v_prov_enabled, v_prov_created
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
     OR NOT v_prov_enabled
     OR NOT v_prov_created THEN
    RAISE EXCEPTION 'FAIL: provision_oidc_user unexpected row: uid=% user=% display=% enabled=% created=%',
      v_prov_uid, v_prov_user, v_prov_display, v_prov_enabled, v_prov_created;
  END IF;

  IF NULLIF(btrim(COALESCE(pg_catalog.current_setting('myctx.user_id', true), '')), '') IS NOT NULL THEN
    RAISE EXCEPTION 'FAIL: mcp.provision_oidc_user leaked myctx.user_id GUC';
  END IF;

  -- Verify starter circles & audit_log
  RESET SESSION AUTHORIZATION;
  SELECT count(*) INTO v_cnt
  FROM context.circle_members
  WHERE user_id = v_prov_uid AND role = 'write' AND circle IN ('u7_circle_a', 'u7_circle_b');
  IF v_cnt <> 2 THEN
    RAISE EXCEPTION 'FAIL: provision_oidc_user expected 2 active starter circles, got %', v_cnt;
  END IF;
  SELECT count(*) INTO v_cnt FROM context.circle_members WHERE user_id = v_prov_uid AND circle = 'u7_archived';
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: provision_oidc_user joined archived circle'; END IF;

  SELECT count(*) INTO v_cnt
  FROM context.audit_log
  WHERE table_name = 'mcp.user_identities'
    AND space = 'alice_smith'
    AND COALESCE(new_data::text, '') LIKE '%alice@example.com%';
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: provision_oidc_user leaked email into audit_log'; END IF;

  -- 7b. Verified-email collision across DIFFERENT (issuer, subject) -> 23505/verified_email_exists!
  SET LOCAL SESSION AUTHORIZATION myctx_mcp;
  v_sqlstate := NULL; v_detail := NULL;
  BEGIN
    PERFORM * FROM mcp.provision_oidc_user(
      'https://auth.other.example',
      'other-sub-alice',
      'alice_other',
      'Alice Other',
      'ALICE@example.com',
      TRUE,
      '{}'
    );
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS v_sqlstate = RETURNED_SQLSTATE, v_detail = PG_EXCEPTION_DETAIL;
  END;
  IF v_sqlstate IS DISTINCT FROM '23505' OR v_detail IS DISTINCT FROM 'verified_email_exists' THEN
    RAISE EXCEPTION 'FAIL: verified email collision expected 23505/verified_email_exists, got %/%', v_sqlstate, v_detail;
  END IF;

  -- 7c. Re-calling for same (issuer, subject) is idempotent; unverified email NEVER overwrites verified email!
  SELECT user_id, username, display_name, enabled, created
  INTO v_prov_uid_2, v_prov_user, v_prov_display, v_prov_enabled, v_prov_created
  FROM mcp.provision_oidc_user(
    'https://accounts.google.com',
    'google-sub-alice',
    'ignored_slug',
    'Ignored Display',
    'unverified.spoof@example.com',
    FALSE,
    '{}'
  );
  IF v_prov_uid_2 <> v_prov_uid OR v_prov_created THEN
    RAISE EXCEPTION 'FAIL: idempotent provision_oidc_user mismatch';
  END IF;
  SELECT email, email_verified INTO v_email, v_email_verified
  FROM mcp.user_identities WHERE issuer = 'https://accounts.google.com' AND subject = 'google-sub-alice';
  IF v_email <> 'alice@example.com' OR NOT v_email_verified THEN
    RAISE EXCEPTION 'FAIL: unverified re-login overwrote verified email (% / %)', v_email, v_email_verified;
  END IF;

  -- Verified email update to another user's verified email ('owner2@example.com') is ignored (no steal!)
  PERFORM * FROM mcp.provision_oidc_user(
    'https://accounts.google.com',
    'google-sub-alice',
    'ignored_slug',
    '',
    'owner2@example.com',
    TRUE,
    '{}'
  );
  SELECT email INTO v_email FROM mcp.user_identities WHERE issuer = 'https://accounts.google.com' AND subject = 'google-sub-alice';
  IF v_email <> 'alice@example.com' THEN
    RAISE EXCEPTION 'FAIL: re-login stole another user verified email (%)', v_email;
  END IF;

  -- Verified email update to an unused email updates cleanly
  PERFORM * FROM mcp.provision_oidc_user(
    'https://accounts.google.com',
    'google-sub-alice',
    'ignored_slug',
    '',
    'alice.updated@example.com',
    TRUE,
    '{}'
  );
  SELECT email, email_verified INTO v_email, v_email_verified
  FROM mcp.user_identities WHERE issuer = 'https://accounts.google.com' AND subject = 'google-sub-alice';
  IF v_email <> 'alice.updated@example.com' OR NOT v_email_verified THEN
    RAISE EXCEPTION 'FAIL: verified email update failed (% / %)', v_email, v_email_verified;
  END IF;

  -- New user with unverified email MUST NOT store email in mcp.user_identities
  SELECT username INTO v_prov_user
  FROM mcp.provision_oidc_user(
    'https://accounts.google.com',
    'google-sub-alice-2',
    'alice_smith',
    'Alice Two',
    'unverified2@example.com',
    FALSE,
    '{}'
  );
  IF v_prov_user <> 'alice_smith_2' THEN
    RAISE EXCEPTION 'FAIL: first user collision expected alice_smith_2, got %', v_prov_user;
  END IF;
  SELECT email, email_verified INTO v_email, v_email_verified
  FROM mcp.user_identities WHERE issuer = 'https://accounts.google.com' AND subject = 'google-sub-alice-2';
  IF v_email <> '' OR v_email_verified THEN
    RAISE EXCEPTION 'FAIL: provision_oidc_user stored unverified email (% / %)', v_email, v_email_verified;
  END IF;

  -- 7d. Disabled user MUST fail closed 42501/user_disabled without creating a second account
  RESET SESSION AUTHORIZATION;
  SELECT count(*) INTO v_user_cnt_pre FROM context.users;
  SET LOCAL SESSION AUTHORIZATION myctx_mcp;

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
  IF v_sqlstate IS DISTINCT FROM '42501' OR v_detail IS DISTINCT FROM 'user_disabled' THEN
    RAISE EXCEPTION 'FAIL: disabled user provision_oidc_user expected 42501/user_disabled, got %/%', v_sqlstate, v_detail;
  END IF;

  RESET SESSION AUTHORIZATION;
  SELECT count(*) INTO v_user_cnt_post FROM context.users;
  IF v_user_cnt_post <> v_user_cnt_pre THEN
    RAISE EXCEPTION 'FAIL: disabled user provision_oidc_user created a new user';
  END IF;

  -- 7e. Circle collisions, 63-char truncation, reserved prefixes, and bare 'space'/'pg' collision guards
  SET LOCAL SESSION AUTHORIZATION myctx_mcp;
  SELECT username INTO v_prov_user
  FROM mcp.provision_oidc_user('https://accounts.google.com', 'google-sub-circle-collide', 'u7_circle_a', 'Circle Collide', '', FALSE, '{}');
  IF v_prov_user <> 'u7_circle_a_2' THEN
    RAISE EXCEPTION 'FAIL: circle collision expected u7_circle_a_2, got %', v_prov_user;
  END IF;

  SELECT username INTO v_prov_user
  FROM mcp.provision_oidc_user('https://accounts.google.com', 'google-sub-long-1', repeat('z', 80), 'Long One', '', FALSE, '{}');
  IF char_length(v_prov_user) <> 63 OR v_prov_user <> repeat('z', 63) THEN
    RAISE EXCEPTION 'FAIL: long slug 1 unexpected: %', v_prov_user;
  END IF;
  SELECT username INTO v_prov_user
  FROM mcp.provision_oidc_user('https://accounts.google.com', 'google-sub-long-2', repeat('z', 80), 'Long Two', '', FALSE, '{}');
  IF char_length(v_prov_user) <> 63 OR v_prov_user <> repeat('z', 61) || '_2' THEN
    RAISE EXCEPTION 'FAIL: long slug 2 unexpected: %', v_prov_user;
  END IF;

  FOREACH v_text IN ARRAY ARRAY['postgres', 'myctx_mcp', 'space_foo', 'pg_bar', '12345', ''] LOOP
    SELECT username INTO v_prov_user
    FROM mcp.provision_oidc_user('https://accounts.google.com', 'google-sub-reserved-' || v_text, v_text, 'Reserved Test', '', FALSE, '{}');
    IF v_prov_user NOT LIKE 'u_%' OR v_prov_user !~ '^[a-z][a-z0-9_]*$' THEN
      RAISE EXCEPTION 'FAIL: reserved slug % mapped to unsafe username %', v_text, v_prov_user;
    END IF;
  END LOOP;

  FOREACH v_text IN ARRAY ARRAY['space', 'pg'] LOOP
    SELECT username INTO v_prov_user
    FROM mcp.provision_oidc_user('https://accounts.google.com', 'google-sub-' || v_text || '-1', v_text, 'First', '', FALSE, '{}');
    IF v_prov_user <> v_text THEN RAISE EXCEPTION 'FAIL: first bare % slug got %', v_text, v_prov_user; END IF;

    SELECT username INTO v_prov_user
    FROM mcp.provision_oidc_user('https://accounts.google.com', 'google-sub-' || v_text || '-2', v_text, 'Second', '', FALSE, '{}');
    IF v_prov_user <> 'u_' || v_text THEN RAISE EXCEPTION 'FAIL: second bare % slug got %', v_text, v_prov_user; END IF;

    SELECT username INTO v_prov_user
    FROM mcp.provision_oidc_user('https://accounts.google.com', 'google-sub-' || v_text || '-3', v_text, 'Third', '', FALSE, '{}');
    IF v_prov_user <> 'u_' || v_text || '_2' THEN RAISE EXCEPTION 'FAIL: third bare % slug got %', v_text, v_prov_user; END IF;
  END LOOP;

  -- 7f. myctx_user and myctx_vault CANNOT execute mcp.provision_oidc_user
  RESET SESSION AUTHORIZATION;
  IF pg_catalog.has_function_privilege(
    'myctx_user',
    'mcp.provision_oidc_user(TEXT, TEXT, TEXT, TEXT, TEXT, BOOLEAN, TEXT[])',
    'EXECUTE'
  ) OR pg_catalog.has_function_privilege(
    'myctx_vault',
    'mcp.provision_oidc_user(TEXT, TEXT, TEXT, TEXT, TEXT, BOOLEAN, TEXT[])',
    'EXECUTE'
  ) THEN
    RAISE EXCEPTION 'FAIL: app capability roles unexpectedly have EXECUTE on mcp.provision_oidc_user';
  END IF;

  RAISE NOTICE 'PASS: 07_sql_users_and_admin.sql';
END $$;

ROLLBACK;

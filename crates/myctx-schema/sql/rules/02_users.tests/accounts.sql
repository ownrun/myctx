-- SQL-Managed Users (UUIDv7 Internal Identity),
-- Fail-Closed Empty/Invalid GUC, context.user_directory, Scopes of Files,
-- Immutable user_id, Username Rename + Space Sync + AAD Preservation,
-- Bidirectional users <-> circles Collision Guard, Invite Lifecycle (issuer/email pinning),
-- Self-Service Session Revocation, and mcp.provision_oidc_user JIT Provisioning.

BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/files.sql
\ir ../../helpers/blob.sql

-- Seed initial test users as owner/superuser (offline operator model; zero runtime admin)
INSERT INTO context.users (username, display_name, enabled)
VALUES
  ('u7_owner1', 'Owner One', TRUE),
  ('u7_owner2', 'Owner Two', TRUE),
  ('u7_member', 'Member', TRUE),
  ('u7_vaulted', 'Vaulted', TRUE);

DO $$
DECLARE
  v_owner1_uid       UUID := context.resolve_user_id('u7_owner1');
  v_owner2_uid       UUID := context.resolve_user_id('u7_owner2');
  v_member_uid       UUID := context.resolve_user_id('u7_member');
  v_vaulted_uid      UUID := context.resolve_user_id('u7_vaulted');
  v_newbie_uid       UUID;
  v_disabled_c_uid   UUID;
  v_rename_uid       UUID;
  v_rename_record_id   UUID;
  v_rename_src_id    UUID;
  v_rename_triage    TEXT;
  v_key_src32        TEXT;
  v_key_thread       TEXT;
  v_key_record         UUID;
  v_key_email_record   UUID;
  v_record_id          UUID;
  v_tok_1            BYTEA := sha256('u7-invite-token-1'::bytea);
  v_tok_conflict     BYTEA := sha256('u7-invite-conflict'::bytea);
  v_tok_expired      BYTEA := sha256('u7-invite-expired'::bytea);
  v_tok_revoke       BYTEA := sha256('u7-invite-revoke'::bytea);
  v_tok_disabled_c   BYTEA := sha256('u7-invite-disabled-creator'::bytea);
  v_tok_disabled     BYTEA := sha256('u7-invite-disabled-account'::bytea);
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
  v_session          UUID := uuidv7();
  v_session_2        UUID := uuidv7();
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
  v_file             UUID;
  v_vault_record_c     UUID;
BEGIN
  -- Verify context.users.tokens_valid_after defaults to '-infinity' (NOT NULL)
  SELECT tokens_valid_after INTO v_tva FROM context.users WHERE id = v_owner1_uid;
  IF v_tva <> '-infinity'::TIMESTAMPTZ THEN
    RAISE EXCEPTION 'FAIL: default tokens_valid_after expected -infinity, got %', v_tva;
  END IF;

  -- Seed one private document + file as u7_owner1 so empty/invalid-GUC probes prove non-empty tables return 0 rows
  SET LOCAL ROLE myctx_request;
  PERFORM pg_catalog.set_config('myctx.user_id', v_owner1_uid::text, true);
  PERFORM pg_catalog.set_config('myctx.scopes', 'console:full', true);
  PERFORM pg_catalog.set_config('myctx.actor', 'suite-07', true);

  INSERT INTO context.circles (name, description, auto_co_own)
  VALUES ('u7_circle_a', 'Circle A owned by owner1', FALSE),
         ('u7_circle_b', 'Circle B owned by owner1', FALSE),
         ('u7_archived', 'Archived circle', FALSE);
  UPDATE context.circles SET archived_at = now() WHERE name = 'u7_archived';

  v_record_id := context.add_record('document', 'u7_owner1', 'Owner1 Vaulted Doc', 'Sensitive doc', p_tags => ARRAY['owner']);

  v_file := pg_temp.file(v_record_id, 'secret.pdf', 'application/pdf', pg_temp.blob(decode('255044462d312e34', 'hex')));

  -- Share both with u7_member so we can test the scopes
  INSERT INTO context.record_members (record_id, user_id, role)
  VALUES (v_record_id, v_member_uid, 'owner'), (v_file, v_member_uid, 'owner');

  -- Have u7_member create a private circle u7_member_circle
  RESET ROLE;
  SET LOCAL ROLE myctx_request;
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
    SET LOCAL ROLE myctx_request;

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

    SELECT count(*) INTO v_cnt FROM context.records;
    IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: invalid-GUC (%) saw % context.records', v_text, v_cnt; END IF;
    SELECT count(*) INTO v_cnt FROM context.circles;
    IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: invalid-GUC (%) saw % context.circles', v_text, v_cnt; END IF;
    SELECT count(*) INTO v_cnt FROM context.audit_log;
    IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: invalid-GUC (%) saw % context.audit_log', v_text, v_cnt; END IF;
    SELECT count(*) INTO v_cnt FROM context.user_directory;
    IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: invalid-GUC (%) saw % context.user_directory rows', v_text, v_cnt; END IF;

    -- Writes fail closed with 42501
    v_blocked := FALSE;
    BEGIN
      INSERT INTO context.circles (name) VALUES ('probe_empty_guc');
    EXCEPTION WHEN insufficient_privilege THEN
      v_blocked := TRUE;
    END;
    IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: invalid-GUC (%) INSERT into context.circles succeeded', v_text; END IF;

    v_blocked := FALSE;
    BEGIN
      PERFORM context.add_record('document', 'u7_owner1', 'Sneaky invalid GUC');
    EXCEPTION WHEN insufficient_privilege THEN
      v_blocked := TRUE;
    END;
    IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: invalid-GUC (%) INSERT into context.records succeeded', v_text; END IF;

    SELECT count(*) INTO v_cnt FROM context.record_texts;
    IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: invalid-GUC (%) saw % context.record_texts', v_text, v_cnt; END IF;
    SELECT count(*) INTO v_cnt FROM pg_temp.files;
    IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: invalid-GUC (%) saw % context.record_versions', v_text, v_cnt; END IF;
  END LOOP;

  -- Non-existent valid UUID GUC fails closed across reads & writes (42501/user_disabled)
  RESET ROLE;
  SET LOCAL ROLE myctx_request;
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
    PERFORM context.add_record('document', 'u7_ghost_nonexistent', 'Orphan attempt');
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS v_sqlstate = RETURNED_SQLSTATE, v_detail = PG_EXCEPTION_DETAIL;
  END;
  IF v_sqlstate IS DISTINCT FROM '42501' OR v_detail IS DISTINCT FROM 'user_disabled' THEN
    RAISE EXCEPTION 'FAIL: nonexistent UUID INSERT expected 42501/user_disabled, got %/%', v_sqlstate, v_detail;
  END IF;
  PERFORM pg_catalog.set_config('myctx.user_id', '', true);
  PERFORM pg_catalog.set_config('myctx.scopes', '', true);

  -- ==========================================================================
  -- 2. myctx_runtime Firewall: ZERO USAGE on context + SELECT ONLY on mcp.users_ro
  -- ==========================================================================
  RESET ROLE;
  IF pg_catalog.has_function_privilege('myctx_runtime', 'context.search(TEXT, TEXT, TEXT[], BOOLEAN, INTEGER, TEXT, TEXT)', 'EXECUTE') THEN
    RAISE EXCEPTION 'FAIL: myctx_runtime has EXECUTE on context.search';
  END IF;

  SET LOCAL SESSION AUTHORIZATION myctx_runtime;

  IF pg_catalog.has_schema_privilege(current_user, 'context', 'USAGE') THEN
    RAISE EXCEPTION 'FAIL: myctx_runtime has USAGE on schema context';
  END IF;

  v_blocked := FALSE;
  BEGIN
    PERFORM * FROM context.search('owner');
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: myctx_runtime executed context.search without schema USAGE';
  END IF;
  IF pg_catalog.has_table_privilege(current_user, 'mcp.users_ro', 'INSERT')
     OR pg_catalog.has_table_privilege(current_user, 'mcp.users_ro', 'UPDATE')
     OR pg_catalog.has_table_privilege(current_user, 'mcp.users_ro', 'DELETE')
     OR NOT pg_catalog.has_table_privilege(current_user, 'mcp.users_ro', 'SELECT') THEN
    RAISE EXCEPTION 'FAIL: myctx_runtime must have SELECT ONLY on mcp.users_ro';
  END IF;

  SELECT count(*) INTO v_cnt
  FROM mcp.users_ro
  WHERE user_id = v_owner1_uid AND username = 'u7_owner1' AND enabled AND merged_into_user_id IS NULL;
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: myctx_runtime could not read u7_owner1 from mcp.users_ro'; END IF;

  -- ==========================================================================
  -- 3. Files Need Their Own Scopes
  -- ==========================================================================
  RESET SESSION AUTHORIZATION;
  SET LOCAL ROLE myctx_request;
  PERFORM pg_catalog.set_config('myctx.user_id', v_member_uid::text, true);
  PERFORM pg_catalog.set_config('myctx.scopes', 'context:read,context:write,sharing:write', true);

  -- Files do not follow their document, so an owner without rights for files can move it, but not the file.
  BEGIN
    UPDATE context.records SET space = 'u7_member' WHERE id IN (v_record_id, v_file) RETURNING id INTO STRICT v_who_uid;
    IF v_who_uid <> v_record_id THEN RAISE EXCEPTION 'FAIL: a file moved without vault:write'; END IF;
    RAISE EXCEPTION USING ERRCODE = 'UNDO0';
  EXCEPTION WHEN SQLSTATE 'UNDO0' THEN NULL;
  END;

  -- A circle owner without rights for files can still remove a member who owns a file in that circle.
  INSERT INTO context.circle_members (circle, user_id, role)
  VALUES ('u7_member_circle', v_vaulted_uid, 'write');

  RESET ROLE;
  SET LOCAL ROLE myctx_request;
  PERFORM pg_catalog.set_config('myctx.user_id', v_vaulted_uid::text, true);
  PERFORM pg_catalog.set_config('myctx.scopes', 'console:full', true);
  v_vault_record_c := context.add_record('file', 'u7_member_circle', 'pin.txt', p_mime => 'text/plain',
    p_checksum => pg_temp.blob('9999'));

  RESET ROLE;
  SET LOCAL ROLE myctx_request;
  PERFORM pg_catalog.set_config('myctx.user_id', v_member_uid::text, true);
  PERFORM pg_catalog.set_config('myctx.scopes', 'context:read,context:write,sharing:write', true);
  DELETE FROM context.circle_members
  WHERE circle = 'u7_member_circle' AND user_id = v_vaulted_uid;

  RESET ROLE;
  SELECT space INTO v_text FROM context.records WHERE id = v_vault_record_c;
  IF v_text <> 'u7_vaulted' THEN
    RAISE EXCEPTION 'FAIL: detached file expected space=u7_vaulted, got %', v_text;
  END IF;

  -- Without vault:read a file can only be found.
  SET LOCAL ROLE myctx_request;
  PERFORM pg_catalog.set_config('myctx.user_id', v_member_uid::text, true);
  PERFORM pg_catalog.set_config('myctx.scopes', 'context:read,context:write', true);
  IF NOT EXISTS (SELECT FROM context.records WHERE id = v_file)
     OR EXISTS (SELECT FROM context.record_versions WHERE record_id = v_file)
     OR EXISTS (SELECT FROM context.record_texts WHERE record_id = v_file) THEN
    RAISE EXCEPTION 'FAIL: wrong rows of a file without vault:read';
  END IF;

  -- ==========================================================================
  -- 4. User Lifecycle, Audit Privacy, Collision Guard, Immutable user_id & Rename
  -- ==========================================================================
  RESET ROLE;
  PERFORM pg_catalog.set_config('myctx.user_id', '', true);
  PERFORM pg_catalog.set_config('myctx.scopes', '', true);
  PERFORM pg_catalog.set_config('myctx.reason', 'offline cli add user', true);

  INSERT INTO context.users (username, display_name, enabled)
  VALUES ('u7_newbie', 'New Kid', TRUE)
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

  -- Verify resolve_user_id()
  IF context.resolve_user_id('  U7_Newbie  ') <> v_newbie_uid OR context.resolve_user_id('u7_does_not_exist') IS NOT NULL THEN
    RAISE EXCEPTION 'FAIL: context.resolve_user_id() mismatch';
  END IF;

  -- Verify another user CANNOT see u7_newbie's context.users audit_log row (zero runtime admin!)
  SET LOCAL ROLE myctx_request;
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

  -- 4b. Bidirectional users <-> circles collision guard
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
  VALUES ('u7_circle_a', v_rename_uid, 'write', v_owner1_uid);

  SET LOCAL ROLE myctx_request;
  PERFORM pg_catalog.set_config('myctx.user_id', v_rename_uid::text, true);
  PERFORM pg_catalog.set_config('myctx.scopes', 'console:full', true);
  v_rename_record_id := context.add_record('document', 'u7_rename_src', 'Rename Vaulted Note', 'Original body before rename', p_tags => ARRAY['rename']);
  PERFORM pg_temp.file(v_rename_record_id, 'doc.pdf', 'application/pdf', pg_temp.blob(decode('255044462d312e34', 'hex')));

  RESET ROLE;
  PERFORM pg_catalog.set_config('myctx.user_id', '', true);
  INSERT INTO mcp.user_identities (issuer, subject, user_id, email, email_verified)
  VALUES ('https://id.example.com', 'sub-rename', v_rename_uid, 'rename@example.com', TRUE);
  INSERT INTO ingest.connected_accounts (owner_user_id, name, kind, config, login)
  VALUES (
    v_rename_uid, 'Rename Mailbox', 'imap',
    '{"host":"imap.example.com","port":993,"folders":["INBOX"]}'::jsonb,
    decode('02' || repeat('00', 48), 'hex')
  )
  RETURNING id INTO v_rename_src_id;
  v_rename_triage := 'email:' || replace(v_rename_src_id::text, '-', '') || ':0123456789abcdef01234567';
  INSERT INTO ingest.email_triage (owner_user_id, connected_account_id, external_key)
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

  -- Valid offline rename succeeds and syncs the personal space, files too
  UPDATE context.users SET username = 'u7_rename_dst' WHERE id = v_rename_uid;

  SET LOCAL ROLE myctx_request;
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

  SELECT count(*) INTO v_cnt FROM context.records WHERE id = v_rename_record_id AND space = 'u7_rename_dst';
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: personal document space did not update to u7_rename_dst'; END IF;
  SELECT count(*) INTO v_cnt FROM context.record_history WHERE record_id = v_rename_record_id
    AND changed_by = 'u7_rename_dst' AND body = 'Original body before rename';
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: renamed user lost the history of a document'; END IF;
  SELECT count(*) INTO v_cnt FROM pg_temp.files f JOIN context.records r ON r.id = f.record_id
    WHERE f.document_id = v_rename_record_id AND r.space = 'u7_rename_dst';
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: a file did not follow the new name'; END IF;
  SELECT count(*) INTO v_cnt FROM context.audit_log WHERE table_name = 'context.users';
  IF v_cnt <> 2 THEN RAISE EXCEPTION 'FAIL: renamed user expected 2 own context.users audit rows, got %', v_cnt; END IF;

  RESET ROLE;
  PERFORM pg_catalog.set_config('myctx.user_id', '', true);
  SELECT count(*) INTO v_cnt FROM ingest.connected_accounts WHERE id = v_rename_src_id AND owner_user_id = v_rename_uid;
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: ingest.connected_accounts owner_user_id corrupted after rename'; END IF;
  SELECT count(*) INTO v_cnt FROM ingest.email_triage WHERE owner_user_id = v_rename_uid AND connected_account_id = v_rename_src_id;
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: ingest.email_triage row lost after rename'; END IF;

  -- 4e. Importer-format external_key is reserved for the connected account owner (trg_records_connected_account_key_guard).
  --     Placed after the rename because the guard follows the user id, not the username.
  v_key_src32 := replace(v_rename_src_id::text, '-', '');
  v_key_thread := 'thread:' || v_key_src32 || ':0123456789abcdef01234567';

  SET LOCAL ROLE myctx_request;
  PERFORM pg_catalog.set_config('myctx.user_id', v_rename_uid::text, true);
  PERFORM pg_catalog.set_config('myctx.scopes', 'context:read,context:write,sharing:write', true);
  INSERT INTO context.circles (name, description, auto_co_own) VALUES ('u7_key_circle', 'Shared imports', TRUE);
  INSERT INTO context.circle_members (circle, user_id, role) VALUES ('u7_key_circle', v_member_uid, 'owner');

  -- The connected account owner sets each key form
  v_key_record := context.add_record('document', 'u7_key_circle', 'Imported thread', p_key => v_key_thread);
  v_key_email_record := context.add_record('document', 'u7_key_circle', 'Imported email', p_key => v_rename_triage);
  PERFORM context.add_record('document', 'u7_rename_dst', 'Imported paperless', p_key => 'paperless:' || v_key_src32 || ':1');

  -- Another writer can still edit a keyed record (save_record writes the key back unchanged) and clear the key
  PERFORM pg_catalog.set_config('myctx.user_id', v_member_uid::text, true);
  UPDATE context.records SET external_key = v_key_thread WHERE id = v_key_record;
  IF NOT FOUND OR pg_temp.save(v_key_record, 'Edited by member') IS DISTINCT FROM 2 THEN RAISE EXCEPTION 'FAIL: co-owner could not edit a keyed record with its key unchanged'; END IF;
  UPDATE context.records SET external_key = NULL WHERE id = v_key_email_record;
  IF NOT FOUND THEN RAISE EXCEPTION 'FAIL: co-owner could not clear an importer key'; END IF;

  -- ...but cannot set one. The first statement is the reported attack: a planted record that the
  -- owner's next thread import would match and fill.
  FOREACH v_text IN ARRAY ARRAY[
    format('SELECT context.add_record(''document'', ''u7_member'', ''Planted'', %L, p_key => %L)',
           '- **Message-Keys:** email:' || v_key_src32 || ':000000000000000000000000', v_key_thread),
    format('SELECT context.add_record(''document'', ''u7_member'', ''Planted'', p_key => %L)', v_rename_triage),
    format('SELECT context.add_record(''document'', ''u7_member'', ''Planted'', p_key => %L)',
           'paperless:' || v_key_src32 || ':2'),
    -- no such connected account
    format('SELECT context.add_record(''document'', ''u7_member'', ''Planted'', p_key => %L)',
           'thread:' || md5('u7-no-such-connected-account') || ':0123456789abcdef01234567'),
    -- a second document under the owner's key: the guard fires before the conflict is resolved
    format('SELECT context.add_record(''document'', ''u7_key_circle'', ''Upserted'', p_key => %L)', v_key_thread),
    format('UPDATE context.records SET external_key = %L WHERE id = %L', v_rename_triage, v_key_email_record)
  ] LOOP
    v_sqlstate := NULL; v_detail := NULL;
    BEGIN
      EXECUTE v_text;
    EXCEPTION WHEN OTHERS THEN
      GET STACKED DIAGNOSTICS v_sqlstate = RETURNED_SQLSTATE, v_detail = PG_EXCEPTION_DETAIL;
    END;
    IF v_sqlstate IS DISTINCT FROM '42501' OR v_detail IS DISTINCT FROM 'connected_account_key_reserved' THEN
      RAISE EXCEPTION 'FAIL: non-owner importer key expected 42501/connected_account_key_reserved, got %/% for: %', v_sqlstate, v_detail, v_text;
    END IF;
  END LOOP;

  -- Unlink by a circle owner who is not the connected account owner, while the fallback space already holds
  -- the same key: the ':detached:' rename is a nested trigger write and must not be refused.
  PERFORM pg_catalog.set_config('myctx.user_id', v_rename_uid::text, true);
  PERFORM context.add_record('document', 'u7_rename_dst', 'Personal twin');
  -- Before, one person could have an import twice.
  RESET ROLE;
  UPDATE context.records SET external_key = v_key_thread WHERE space = 'u7_rename_dst' AND title = 'Personal twin';
  SET LOCAL ROLE myctx_request;
  PERFORM pg_catalog.set_config('myctx.user_id', v_member_uid::text, true);
  DELETE FROM context.record_circles WHERE record_id = v_key_record AND circle = 'u7_key_circle';
  IF NOT FOUND THEN RAISE EXCEPTION 'FAIL: circle owner could not unlink a keyed record'; END IF;

  RESET ROLE;
  PERFORM pg_catalog.set_config('myctx.user_id', '', true);
  SELECT count(*) INTO v_cnt FROM context.records
  WHERE id = v_key_record AND space = 'u7_rename_dst' AND external_key LIKE v_key_thread || ':detached:%';
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: unlinked keyed record was not moved and renamed with :detached:'; END IF;

  -- ==========================================================================
  -- 5. Invites: Single-Use Redemption, allowed_issuer, expected_email,
  --    Starter Circles Non-Downgrade, Cross-User Conflict Rollback & Touch/BCL
  -- ==========================================================================
  -- Make u7_newbie ALREADY an owner of u7_circle_a to verify redeem_invite NEVER downgrades existing owner!
  INSERT INTO context.circle_members (circle, user_id, role, invited_by)
  VALUES ('u7_circle_a', v_newbie_uid, 'owner', v_owner1_uid);

  INSERT INTO mcp.user_invites (token_hash, user_id, created_by, starter_circles, expires_at, revoked_at)
  VALUES (v_tok_revoke, v_newbie_uid, v_owner1_uid, '{}', now() + interval '1 hour', now());

  INSERT INTO mcp.user_invites (token_hash, user_id, created_by, starter_circles, expires_at)
  VALUES
    (v_tok_1,          v_newbie_uid,  v_owner1_uid,     ARRAY['u7_circle_b', 'u7_circle_a'], now() + interval '1 hour'),
    (v_tok_conflict,   v_vaulted_uid, v_owner1_uid,     '{}',                                now() + interval '1 hour'),
    (v_tok_expired,    v_vaulted_uid, v_owner1_uid,     '{}',                                now() - interval '1 minute'),
    (v_tok_disabled_c, v_vaulted_uid, v_disabled_c_uid, ARRAY['u7_circle_a'],                now() + interval '1 hour'),
    (v_tok_disabled,   v_disabled_c_uid, v_owner1_uid,  '{}',                                now() + interval '1 hour');

  INSERT INTO mcp.user_invites (
    token_hash, user_id, created_by, starter_circles, expires_at,
    allowed_issuer, expected_email
  )
  VALUES (
    v_tok_pinned, v_vaulted_uid, v_owner1_uid, '{}', now() + interval '1 hour',
    'https://pinned.example.com', 'Expected@Example.COM'
  );

  -- Switch to myctx_runtime for mcp.redeem_invite, mcp.touch_identity_login, mcp.advance_identity_tokens_valid_after
  PERFORM pg_catalog.set_config('myctx.user_id', '', true);
  PERFORM pg_catalog.set_config('myctx.scopes', '', true);
  SET LOCAL SESSION AUTHORIZATION myctx_runtime;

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

  -- The account of the invite is disabled -> 42501/user_disabled
  v_sqlstate := NULL; v_detail := NULL;
  BEGIN
    PERFORM * FROM mcp.redeem_invite(v_tok_disabled, 'https://id.example.com', 'sub-disabled', 'disabled@example.com', TRUE);
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS v_sqlstate = RETURNED_SQLSTATE, v_detail = PG_EXCEPTION_DETAIL;
  END;
  IF v_sqlstate IS DISTINCT FROM '42501' OR v_detail IS DISTINCT FROM 'user_disabled' THEN
    RAISE EXCEPTION 'FAIL: invite of a disabled account expected 42501/user_disabled, got %/%', v_sqlstate, v_detail;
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
  SET LOCAL SESSION AUTHORIZATION myctx_runtime;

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

  -- Test mcp.touch_identity_login(TEXT, TEXT) and mcp.advance_identity_tokens_valid_after(TEXT, TEXT, TIMESTAMPTZ)
  SET LOCAL SESSION AUTHORIZATION myctx_runtime;
  PERFORM mcp.touch_identity_login('https://id.example.com', 'sub-vaulted');
  SELECT email, last_login_at INTO v_email, v_last_login
  FROM mcp.user_identities WHERE issuer = 'https://id.example.com' AND subject = 'sub-vaulted';
  IF v_email <> 'vaulted@example.com' OR v_last_login IS NULL THEN
    RAISE EXCEPTION 'FAIL: touch_identity_login did not preserve email or set last_login_at';
  END IF;

  SELECT mcp.advance_identity_tokens_valid_after('https://id.example.com', 'sub-vaulted', now()) INTO v_tva;
  IF v_tva IS NULL THEN
    RAISE EXCEPTION 'FAIL: advance_identity_tokens_valid_after returned NULL for existing identity';
  END IF;
  SELECT mcp.advance_identity_tokens_valid_after('https://id.example.com', 'sub-vaulted', now()) INTO v_tva_2;
  IF v_tva_2 < v_tva + interval '1 second' THEN
    RAISE EXCEPTION 'FAIL: same-second advance_identity_tokens_valid_after did not advance monotonically (% -> %)', v_tva, v_tva_2;
  END IF;
  -- A provider whose clock is ahead has dated its tokens like the logout.
  IF mcp.advance_identity_tokens_valid_after('https://id.example.com', 'sub-vaulted', date_trunc('second', now()) + interval '20 seconds')
     IS DISTINCT FROM date_trunc('second', now()) + interval '21 seconds' THEN
    RAISE EXCEPTION 'FAIL: tokens from the second of the logout stay valid if the clock of the provider is ahead';
  END IF;
  IF mcp.advance_identity_tokens_valid_after('https://id.example.com', 'nonexistent-sub', now()) IS NOT NULL THEN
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
  SET LOCAL ROLE myctx_request;
  PERFORM pg_catalog.set_config('myctx.user_id', v_vaulted_uid::text, true);
  PERFORM pg_catalog.set_config('myctx.scopes', 'context:read,context:write', true);

  -- Without console:full -> 42501
  v_blocked := FALSE;
  BEGIN
    PERFORM context.revoke_my_sessions(uuidv7(), NULL);
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: revoke_my_sessions succeeded without console:full';
  END IF;

  -- With console:full -> advances tokens_valid_after + revokes own web_sessions ONLY
  PERFORM pg_catalog.set_config('myctx.scopes', 'console:full', true);
  SELECT context.revoke_my_sessions(v_session, 'rauthy') INTO v_tva;
  SELECT context.revoke_my_sessions(v_session_2, NULL) INTO v_tva_2;
  IF v_tva_2 < v_tva + interval '1 second' THEN
    RAISE EXCEPTION 'FAIL: repeated revoke_my_sessions did not advance monotonically (% -> %)', v_tva, v_tva_2;
  END IF;

  RESET ROLE;
  SELECT count(*) INTO v_cnt FROM mcp.web_sessions WHERE user_id = v_vaulted_uid AND revoked_at IS NULL;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: revoke_my_sessions left % active sessions for caller', v_cnt; END IF;
  SELECT count(*) INTO v_cnt FROM mcp.web_sessions WHERE user_id = v_newbie_uid AND revoked_at IS NULL;
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: revoke_my_sessions touched another user session'; END IF;
  SELECT string_agg(concat_ws(' ', action, actor, provider_id, session_id, (details ->> 'tokens_valid_after')::timestamptz), ', ' ORDER BY id)
  INTO v_text FROM mcp.auth_audit_log WHERE user_id = v_vaulted_uid AND action LIKE 'session.%';
  IF v_text IS DISTINCT FROM concat('session.revoked_all console-ui rauthy ', v_session, ' ', v_tva,
    ', session.revoked_all console-ui ', v_session_2, ' ', v_tva_2) THEN
    RAISE EXCEPTION 'FAIL: revoke_my_sessions wrote to the log: %', v_text;
  END IF;

  -- Administration commands report how many sessions were still valid, and end the others too.
  INSERT INTO mcp.web_sessions (
    token_hash, user_id, identity_issuer, identity_subject,
    csrf_secret, authenticated_at, eligibility_checked_at, last_seen_at,
    idle_expires_at, absolute_expires_at
  )
  VALUES (sha256('u7-ws-4'::bytea), v_newbie_uid, 'https://id.example.com', 'sub-newbie', sha256('c4'::bytea),
    now() - interval '8 days', now() - interval '8 days', now() - interval '8 days',
    now() - interval '1 day', now() + interval '20 days');
  IF mcp.revoke_web_sessions(v_newbie_uid) <> 1 OR mcp.revoke_web_sessions(v_newbie_uid) <> 0 THEN
    RAISE EXCEPTION 'FAIL: revoke_web_sessions miscounted';
  END IF;
  IF EXISTS (SELECT FROM mcp.web_sessions WHERE user_id = v_newbie_uid AND revoked_at IS NULL) THEN
    RAISE EXCEPTION 'FAIL: revoke_web_sessions left a session';
  END IF;

  -- Disable u7_newbie offline so we can test provision_oidc_user disabled guard
  UPDATE context.users SET enabled = FALSE WHERE id = v_newbie_uid;
  IF context.resolve_user_id('u7_newbie') IS NOT NULL THEN
    RAISE EXCEPTION 'FAIL: disabled u7_newbie still resolved via resolve_user_id()';
  END IF;

  -- ==========================================================================
  -- 7. mcp.provision_oidc_user: JIT Provisioning, Verified-Email Guard, Idempotency,
  --    Disabled Guard, Slug Collision & Reserved Prefixing, Role Firewall
  -- ==========================================================================
  PERFORM pg_catalog.set_config('myctx.user_id', '', true);
  PERFORM pg_catalog.set_config('myctx.scopes', '', true);
  PERFORM pg_catalog.set_config('myctx.actor', '', true);
  PERFORM pg_catalog.set_config('myctx.reason', '', true);

  SET LOCAL SESSION AUTHORIZATION myctx_runtime;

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
  SET LOCAL SESSION AUTHORIZATION myctx_runtime;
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
  SET LOCAL SESSION AUTHORIZATION myctx_runtime;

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

  -- 7e. Circle collisions, 63-char truncation, and names that do not start with a letter
  SET LOCAL SESSION AUTHORIZATION myctx_runtime;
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

  FOREACH v_text IN ARRAY ARRAY['12345', ''] LOOP
    SELECT username INTO v_prov_user
    FROM mcp.provision_oidc_user('https://accounts.google.com', 'google-sub-start-' || v_text, v_text, 'Start Test', '', FALSE, '{}');
    IF v_prov_user NOT LIKE 'u_%' OR v_prov_user !~ '^[a-z][a-z0-9_]*$' THEN
      RAISE EXCEPTION 'FAIL: slug % mapped to unsafe username %', v_text, v_prov_user;
    END IF;
  END LOOP;

  -- The issuer can be longer than the reason in the history.
  SELECT username INTO v_prov_user
  FROM mcp.provision_oidc_user('https://' || repeat('i', 1008) || '.example', 'long-issuer', 'long_issuer', '', '', FALSE, '{}');
  IF v_prov_user <> 'long_issuer' THEN
    RAISE EXCEPTION 'FAIL: a long issuer mapped to username %', v_prov_user;
  END IF;

  -- 7f. myctx_request CANNOT execute mcp.provision_oidc_user
  RESET SESSION AUTHORIZATION;
  IF pg_catalog.has_function_privilege(
    'myctx_request',
    'mcp.provision_oidc_user(TEXT, TEXT, TEXT, TEXT, TEXT, BOOLEAN, TEXT[])',
    'EXECUTE'
  ) THEN
    RAISE EXCEPTION 'FAIL: myctx_request unexpectedly has EXECUTE on mcp.provision_oidc_user';
  END IF;

END $$;

ROLLBACK;

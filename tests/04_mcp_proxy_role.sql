-- SQL Test Suite 04: lifecontext_mcp Fail-Closed Proxy Role, Static Capability Role Switch,
-- context.acting_user_id()/acting_user() Attribution, mcp.* / ingest.* Mutual Isolation & Instant Kill-Switch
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

-- Seed SQL-managed test users, identity & circle as owner/superuser before switching to proxy
INSERT INTO context.users (username, display_name, can_access_vault, is_admin, enabled)
VALUES
  ('t_mcp_alice', 'MCP Alice', TRUE,  FALSE, TRUE),
  ('t_mcp_bob',   'MCP Bob',   TRUE,  FALSE, TRUE);

INSERT INTO mcp.user_identities (issuer, subject, user_id, email)
VALUES ('https://id.example.com', 'sub-t-mcp-alice', context.resolve_user_id('t_mcp_alice'), 'alice@example.com');

INSERT INTO context.circles (name, description, auto_co_own, created_by)
VALUES ('t_mcp_family', 'MCP proxy test circle', FALSE, 't_mcp_alice')
ON CONFLICT (name) DO NOTHING;

INSERT INTO context.circle_members (circle, user_id, role, invited_by)
VALUES
  ('t_mcp_family', context.resolve_user_id('t_mcp_alice'), 'owner', 't_mcp_alice'),
  ('t_mcp_family', context.resolve_user_id('t_mcp_bob'),   'write', 't_mcp_alice')
ON CONFLICT (circle, user_id) DO NOTHING;

DO $$
DECLARE
  v_alice_uid   UUID := context.resolve_user_id('t_mcp_alice');
  v_bob_uid     UUID := context.resolve_user_id('t_mcp_bob');
  v_item_id     UUID;
  v_source_id   UUID;
  v_source_id_2 UUID;
  v_triage_key  TEXT;
  v_triage_key2 TEXT;
  v_family_id   UUID := uuidv7();
  v_hash_1      BYTEA := sha256('test-refresh-token-1'::bytea);
  v_hash_2      BYTEA := sha256('test-refresh-token-2'::bytea);
  v_who_uid     UUID;
  v_who         TEXT;
  v_actor       TEXT;
  v_app         TEXT;
  v_reason      TEXT;
  v_cnt         INTEGER;
  v_blocked     BOOLEAN;
BEGIN
  -- 1. Acting as lifecontext_mcp session_user directly (identical to real PgPool connection):
  --    MUST fail closed on context.* and vault.* before role switch.
  SET LOCAL SESSION AUTHORIZATION lifecontext_mcp;

  IF pg_catalog.has_schema_privilege(current_user, 'context', 'USAGE') THEN
    RAISE EXCEPTION 'FAIL: lifecontext_mcp unexpectedly has USAGE on schema context';
  END IF;
  IF pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE') THEN
    RAISE EXCEPTION 'FAIL: lifecontext_mcp unexpectedly has USAGE on schema vault';
  END IF;
  IF NOT pg_catalog.has_schema_privilege(current_user, 'mcp', 'USAGE') THEN
    RAISE EXCEPTION 'FAIL: lifecontext_mcp lacks USAGE on schema mcp';
  END IF;
  IF NOT pg_catalog.pg_has_role(current_user, 'lifecontext_user', 'SET') THEN
    RAISE EXCEPTION 'FAIL: lifecontext_mcp lacks SET membership on lifecontext_user';
  END IF;
  IF NOT pg_catalog.pg_has_role(current_user, 'lifecontext_vault', 'SET') THEN
    RAISE EXCEPTION 'FAIL: lifecontext_mcp lacks SET membership on lifecontext_vault';
  END IF;

  -- Schema/table ACLs must block all access to context.* & vault.* before role switch
  v_blocked := FALSE;
  BEGIN
    PERFORM count(*) FROM context.items;
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: lifecontext_mcp read context.items without switching role';
  END IF;

  v_blocked := FALSE;
  BEGIN
    PERFORM count(*) FROM context.users;
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: lifecontext_mcp read context.users directly';
  END IF;

  v_blocked := FALSE;
  BEGIN
    PERFORM count(*) FROM context.user_directory;
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: lifecontext_mcp read context.user_directory directly';
  END IF;

  v_blocked := FALSE;
  BEGIN
    PERFORM count(*) FROM vault.secrets;
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: lifecontext_mcp read vault.secrets without switching role';
  END IF;

  v_blocked := FALSE;
  BEGIN
    PERFORM count(*) FROM vault.files;
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: lifecontext_mcp read vault.files without switching role';
  END IF;

  -- 2. Proxy CAN manage mcp.refresh_tokens (INSERT, SELECT FOR UPDATE, UPDATE, DELETE)
  INSERT INTO mcp.refresh_tokens (token_hash, family_id, oidc_issuer, oidc_subject, user_id, client_id, scope, expires_at)
  VALUES (v_hash_1, v_family_id, 'https://id.example.com', 'sub-t-mcp-alice', v_alice_uid, 'claude-lifecontext', 'lifecontext offline_access', now() + interval '30 days');

  -- Invalid token_hash length rejected by CHECK constraint
  v_blocked := FALSE;
  BEGIN
    INSERT INTO mcp.refresh_tokens (token_hash, family_id, oidc_issuer, oidc_subject, user_id, client_id, scope, expires_at)
    VALUES ('\xdeadbeef'::bytea, v_family_id, 'https://id.example.com', 'sub-t-mcp-alice', v_alice_uid, 'claude-lifecontext', 'lifecontext', now() + interval '1 day');
  EXCEPTION WHEN check_violation THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: short token_hash was accepted into mcp.refresh_tokens';
  END IF;

  -- Simulate rotation via SELECT ... FOR UPDATE + UPDATE + INSERT
  PERFORM 1 FROM mcp.refresh_tokens WHERE token_hash = v_hash_1 FOR UPDATE;
  UPDATE mcp.refresh_tokens
  SET replaced_by = v_hash_2, replaced_at = now(), last_used_at = now()
  WHERE token_hash = v_hash_1;

  INSERT INTO mcp.refresh_tokens (token_hash, family_id, oidc_issuer, oidc_subject, user_id, client_id, scope, expires_at)
  VALUES (v_hash_2, v_family_id, 'https://id.example.com', 'sub-t-mcp-alice', v_alice_uid, 'claude-lifecontext', 'lifecontext offline_access', now() + interval '30 days');

  DELETE FROM mcp.refresh_tokens WHERE token_hash = v_hash_1;

  -- 2b. Proxy has SELECT ONLY on mcp.users_ro, mcp.user_identities, mcp.user_invites
  SELECT count(*) INTO v_cnt
  FROM mcp.users_ro u
  JOIN mcp.user_identities ui ON ui.user_id = u.user_id
  WHERE ui.issuer = 'https://id.example.com'
    AND ui.subject = 'sub-t-mcp-alice'
    AND u.user_id = v_alice_uid
    AND u.username = 't_mcp_alice'
    AND u.enabled;
  IF v_cnt <> 1 THEN
    RAISE EXCEPTION 'FAIL: lifecontext_mcp could not SELECT from mcp.users_ro + mcp.user_identities';
  END IF;

  v_blocked := FALSE;
  BEGIN
    INSERT INTO mcp.users_ro (user_id, username, display_name, can_access_vault, is_admin, enabled)
    VALUES (uuidv7(), 'evil_user', 'Evil', TRUE, TRUE, TRUE);
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: lifecontext_mcp was allowed to INSERT into mcp.users_ro';
  END IF;

  v_blocked := FALSE;
  BEGIN
    UPDATE mcp.users_ro SET enabled = FALSE WHERE user_id = v_alice_uid;
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: lifecontext_mcp was allowed to UPDATE mcp.users_ro';
  END IF;

  v_blocked := FALSE;
  BEGIN
    DELETE FROM mcp.users_ro WHERE user_id = v_alice_uid;
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: lifecontext_mcp was allowed to DELETE from mcp.users_ro';
  END IF;

  v_blocked := FALSE;
  BEGIN
    INSERT INTO mcp.user_identities (issuer, subject, user_id)
    VALUES ('https://evil.example', 'sub-evil', v_bob_uid);
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: lifecontext_mcp was allowed to INSERT into mcp.user_identities';
  END IF;

  v_blocked := FALSE;
  BEGIN
    INSERT INTO mcp.user_invites (token_hash, user_id, created_by, expires_at)
    VALUES (sha256('evil'::bytea), v_bob_uid, 't_mcp_alice', now() + interval '1 hour');
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: lifecontext_mcp was allowed to INSERT into mcp.user_invites';
  END IF;

  -- 2c. Proxy has RW on mcp.oauth_clients
  INSERT INTO mcp.oauth_clients (client_id, client_name, redirect_uris, actor)
  VALUES ('dcr_test_client_001', 'Test CLI', ARRAY['http://127.0.0.1:43210/callback'], 'test-cli');

  UPDATE mcp.oauth_clients SET last_used_at = now() WHERE client_id = 'dcr_test_client_001';
  SELECT count(*) INTO v_cnt FROM mcp.oauth_clients WHERE client_id = 'dcr_test_client_001';
  IF v_cnt <> 1 THEN
    RAISE EXCEPTION 'FAIL: lifecontext_mcp could not read inserted mcp.oauth_clients row';
  END IF;
  DELETE FROM mcp.oauth_clients WHERE client_id = 'dcr_test_client_001';

  -- 2d. Proxy CAN manage ingest.sources & ingest.imap_cursors (encrypted credentials stay isolated from users)
  INSERT INTO ingest.sources (owner_user_id, aad_owner, name, kind, config, credentials_enc, credentials_nonce)
  VALUES (
    v_alice_uid,
    v_alice_uid::text,
    'Personal Gmail',
    'imap',
    '{"host":"imap.gmail.com","port":993,"folders":["INBOX"]}'::jsonb,
    '\x0102030405060708'::bytea,
    '\x000102030405060708090a0b'::bytea
  )
  RETURNING id INTO v_source_id;

  INSERT INTO ingest.imap_cursors (source_id, folder, uidvalidity, last_uid)
  VALUES (v_source_id, 'INBOX', 42, 100);

  -- Invalid nonce length rejected by CHECK constraint
  v_blocked := FALSE;
  BEGIN
    INSERT INTO ingest.sources (owner_user_id, aad_owner, name, kind, config, credentials_enc, credentials_nonce)
    VALUES (v_alice_uid, v_alice_uid::text, 'Bad Nonce', 'imap', '{}'::jsonb, '\x0102'::bytea, '\x0102'::bytea);
  EXCEPTION WHEN check_violation THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: short credentials_nonce was accepted into ingest.sources';
  END IF;

  -- Invalid kind slug rejected by CHECK constraint
  v_blocked := FALSE;
  BEGIN
    INSERT INTO ingest.sources (owner_user_id, aad_owner, name, kind, config, credentials_enc, credentials_nonce)
    VALUES (v_alice_uid, v_alice_uid::text, 'Bad Kind', 'IMAP-Bad!', '{}'::jsonb, '\x0102'::bytea, '\x000102030405060708090a0b'::bytea);
  EXCEPTION WHEN check_violation THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: invalid kind slug was accepted into ingest.sources';
  END IF;

  -- 2e. Proxy has APPEND-ONLY (SELECT, INSERT ONLY; NO UPDATE/DELETE) on ingest.audit_log
  INSERT INTO ingest.audit_log (owner_role, source_id, action, actor, auth_key_id, session_jti, enc_key_id, details)
  VALUES ('t_mcp_alice', v_source_id, 'source.created', 'sources-ui', 'kid-test', 'jti-test', 'v1:0123456789abcdef', '{"host":"imap.gmail.com"}'::jsonb);

  SELECT count(*) INTO v_cnt FROM ingest.audit_log WHERE source_id = v_source_id AND action = 'source.created';
  IF v_cnt <> 1 THEN
    RAISE EXCEPTION 'FAIL: lifecontext_mcp could not SELECT inserted ingest.audit_log row';
  END IF;

  v_blocked := FALSE;
  BEGIN
    UPDATE ingest.audit_log SET action = 'tampered' WHERE source_id = v_source_id;
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: lifecontext_mcp was allowed to UPDATE ingest.audit_log';
  END IF;

  v_blocked := FALSE;
  BEGIN
    DELETE FROM ingest.audit_log WHERE source_id = v_source_id;
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: lifecontext_mcp was allowed to DELETE from ingest.audit_log';
  END IF;

  -- 2f. Proxy has SELECT, INSERT, DELETE ONLY (no UPDATE) on ingest.email_triage,
  --     hash-only & source-bound external_key CHECK enforced, plus ON DELETE CASCADE.
  v_triage_key := 'email:' || replace(v_source_id::text, '-', '') || ':0123456789abcdef01234567';
  INSERT INTO ingest.email_triage (owner_user_id, source_id, external_key)
  VALUES (v_alice_uid, v_source_id, v_triage_key);

  -- Idempotent re-dismiss via ON CONFLICT DO NOTHING (zero UPDATE needed)
  INSERT INTO ingest.email_triage (owner_user_id, source_id, external_key)
  VALUES (v_alice_uid, v_source_id, v_triage_key)
  ON CONFLICT (source_id, external_key) DO NOTHING;

  SELECT count(*) INTO v_cnt
  FROM ingest.email_triage
  WHERE owner_user_id = v_alice_uid AND source_id = v_source_id AND external_key = v_triage_key;
  IF v_cnt <> 1 THEN
    RAISE EXCEPTION 'FAIL: lifecontext_mcp could not SELECT inserted ingest.email_triage row';
  END IF;

  -- Reject raw/non-hash external_key
  v_blocked := FALSE;
  BEGIN
    INSERT INTO ingest.email_triage (owner_user_id, source_id, external_key)
    VALUES (v_alice_uid, v_source_id, 'Subject: Confidential Bank Statement');
  EXCEPTION WHEN check_violation THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: raw external_key was accepted into ingest.email_triage';
  END IF;

  -- Reject cross-source external_key (valid format, wrong source_id prefix)
  v_blocked := FALSE;
  BEGIN
    INSERT INTO ingest.email_triage (owner_user_id, source_id, external_key)
    VALUES (v_alice_uid, v_source_id, 'email:00000000000000000000000000000000:0123456789abcdef01234567');
  EXCEPTION WHEN check_violation THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: cross-source external_key was accepted into ingest.email_triage';
  END IF;

  -- Reject invalid status value
  v_blocked := FALSE;
  BEGIN
    INSERT INTO ingest.email_triage (owner_user_id, source_id, external_key, status)
    VALUES (v_alice_uid, v_source_id, 'email:' || replace(v_source_id::text, '-', '') || ':fedcba9876543210fedcba98', 'snoozed');
  EXCEPTION WHEN check_violation THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: invalid status was accepted into ingest.email_triage';
  END IF;

  -- Reject UPDATE on ingest.email_triage (least-privilege: SELECT, INSERT, DELETE ONLY)
  v_blocked := FALSE;
  BEGIN
    UPDATE ingest.email_triage SET status = 'dismissed' WHERE source_id = v_source_id;
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: lifecontext_mcp was allowed to UPDATE ingest.email_triage';
  END IF;

  -- DELETE succeeds for undismiss
  DELETE FROM ingest.email_triage WHERE owner_user_id = v_alice_uid AND source_id = v_source_id AND external_key = v_triage_key;
  SELECT count(*) INTO v_cnt FROM ingest.email_triage WHERE source_id = v_source_id;
  IF v_cnt <> 0 THEN
    RAISE EXCEPTION 'FAIL: lifecontext_mcp DELETE from ingest.email_triage did not remove row';
  END IF;

  -- ON DELETE CASCADE removes triage rows when parent source is deleted
  INSERT INTO ingest.sources (owner_user_id, aad_owner, name, kind, config, credentials_enc, credentials_nonce)
  VALUES (
    v_alice_uid,
    v_alice_uid::text,
    'Cascade Test Mailbox',
    'imap',
    '{"host":"imap.example.com","port":993,"folders":["INBOX"]}'::jsonb,
    '\x0102030405060708'::bytea,
    '\x000102030405060708090a0b'::bytea
  )
  RETURNING id INTO v_source_id_2;

  v_triage_key2 := 'email:' || replace(v_source_id_2::text, '-', '') || ':abcdef0123456789abcdef01';
  INSERT INTO ingest.email_triage (owner_user_id, source_id, external_key)
  VALUES (v_alice_uid, v_source_id_2, v_triage_key2);

  DELETE FROM ingest.sources WHERE id = v_source_id_2;
  SELECT count(*) INTO v_cnt FROM ingest.email_triage WHERE source_id = v_source_id_2;
  IF v_cnt <> 0 THEN
    RAISE EXCEPTION 'FAIL: ON DELETE CASCADE did not remove ingest.email_triage rows';
  END IF;

  -- 3. Atomic 1-RTT user role switch via mcp.users_ro (identical to DbPools::with_user_tx)
  PERFORM
    pg_catalog.set_config(
      'role',
      CASE WHEN u.can_access_vault THEN 'lifecontext_vault' ELSE 'lifecontext_user' END,
      true
    ),
    pg_catalog.set_config('lifecontext.user_id', u.user_id::text, true),
    pg_catalog.set_config('search_path', 'pg_catalog, context, public', true),
    pg_catalog.set_config('lifecontext.actor', 'claude-mcp', true),
    pg_catalog.set_config('lifecontext.reason', 'mcp proxy write test', true)
  FROM mcp.users_ro u
  WHERE u.user_id = v_alice_uid AND u.enabled = TRUE
  LIMIT 1;

  SELECT user_id, username INTO v_who_uid, v_who FROM context.whoami();
  IF v_who_uid <> v_alice_uid OR v_who <> 't_mcp_alice' THEN
    RAISE EXCEPTION 'FAIL: whoami() returned (%, %), expected (%, t_mcp_alice)', v_who_uid, v_who, v_alice_uid;
  END IF;

  -- Mutual isolation: switched capability role CANNOT access mcp.*, ingest.*, or context.users!
  IF pg_catalog.has_schema_privilege(current_user, 'mcp', 'USAGE') THEN
    RAISE EXCEPTION 'FAIL: lifecontext_vault unexpectedly has USAGE on schema mcp';
  END IF;

  v_blocked := FALSE;
  BEGIN
    PERFORM count(*) FROM context.users;
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: lifecontext_vault read context.users directly';
  END IF;

  v_blocked := FALSE;
  BEGIN
    PERFORM count(*) FROM mcp.refresh_tokens;
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: lifecontext_vault read mcp.refresh_tokens';
  END IF;

  v_blocked := FALSE;
  BEGIN
    PERFORM count(*) FROM mcp.users_ro;
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: lifecontext_vault read mcp.users_ro';
  END IF;

  v_blocked := FALSE;
  BEGIN
    PERFORM count(*) FROM mcp.oauth_clients;
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: lifecontext_vault read mcp.oauth_clients';
  END IF;

  IF pg_catalog.has_schema_privilege(current_user, 'ingest', 'USAGE') THEN
    RAISE EXCEPTION 'FAIL: lifecontext_vault unexpectedly has USAGE on schema ingest';
  END IF;

  v_blocked := FALSE;
  BEGIN
    PERFORM count(*) FROM ingest.sources;
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: lifecontext_vault read ingest.sources';
  END IF;

  v_blocked := FALSE;
  BEGIN
    PERFORM count(*) FROM ingest.imap_cursors;
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: lifecontext_vault read ingest.imap_cursors';
  END IF;

  v_blocked := FALSE;
  BEGIN
    PERFORM count(*) FROM ingest.audit_log;
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: lifecontext_vault read ingest.audit_log';
  END IF;

  v_blocked := FALSE;
  BEGIN
    PERFORM count(*) FROM ingest.email_triage;
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: lifecontext_vault read ingest.email_triage';
  END IF;

  -- Insert item + check context.acting_user() attribution in tamper-proof audit_log
  INSERT INTO context.items (space, title, body, tags)
  VALUES ('t_mcp_alice', 'Alice MCP Note', 'Created via MCP proxy', ARRAY['personal', 'mcp'])
  RETURNING id INTO v_item_id;

  SELECT changed_by, actor_app, change_reason
  INTO v_actor, v_app, v_reason
  FROM context.audit_log
  WHERE item_id = v_item_id AND action = 'INSERT';

  IF v_actor <> 't_mcp_alice' THEN
    RAISE EXCEPTION 'FAIL: audit_log.changed_by was %, expected t_mcp_alice (not proxy/capability role)', v_actor;
  END IF;
  IF v_app <> 'claude-mcp' OR v_reason <> 'mcp proxy write test' THEN
    RAISE EXCEPTION 'FAIL: audit actor/reason mismatch: actor=% reason=%', v_app, v_reason;
  END IF;

  -- Two-statement vault.files insert succeeds under switched role
  INSERT INTO vault.files (item_id, filename, description, mime_type, external_uri, checksum)
  VALUES (
    v_item_id,
    'scan.pdf',
    'Server blob test',
    'application/pdf',
    'blob:sha256/' || encode(sha256('dummy'::bytea), 'hex'),
    encode(sha256('dummy'::bytea), 'hex')
  );

  -- 4. Switch to t_mcp_bob: cannot see alice's item, files, or mcp.refresh_tokens
  RESET ROLE;
  PERFORM pg_catalog.set_config('lifecontext.user_id', '', true);
  PERFORM
    pg_catalog.set_config('role', 'lifecontext_vault', true),
    pg_catalog.set_config('lifecontext.user_id', v_bob_uid::text, true);

  SELECT count(*) INTO v_cnt FROM context.items WHERE id = v_item_id;
  IF v_cnt <> 0 THEN
    RAISE EXCEPTION 'FAIL: t_mcp_bob saw t_mcp_alice item through proxy';
  END IF;

  SELECT count(*) INTO v_cnt FROM vault.active_files WHERE item_id = v_item_id;
  IF v_cnt <> 0 THEN
    RAISE EXCEPTION 'FAIL: t_mcp_bob saw t_mcp_alice file through proxy';
  END IF;

  v_blocked := FALSE;
  BEGIN
    PERFORM count(*) FROM mcp.refresh_tokens;
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: t_mcp_bob read mcp.refresh_tokens';
  END IF;

  v_blocked := FALSE;
  BEGIN
    PERFORM count(*) FROM ingest.email_triage;
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: t_mcp_bob read ingest.email_triage';
  END IF;

  -- 5. RESET ROLE + clear GUC (end of tx / after_release): returns to lifecontext_mcp with zero privilege on context.*
  RESET ROLE;
  PERFORM pg_catalog.set_config('lifecontext.user_id', '', true);

  v_blocked := FALSE;
  BEGIN
    PERFORM count(*) FROM context.items;
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: lifecontext_mcp retained access to context.items after RESET ROLE';
  END IF;

  -- 6. Instant per-user kill-switch: disabling t_mcp_alice in context.users immediately hides user from enabled lookup
  RESET SESSION AUTHORIZATION;
  UPDATE context.users SET enabled = FALSE WHERE id = v_alice_uid;

  SET LOCAL SESSION AUTHORIZATION lifecontext_mcp;
  SELECT count(*) INTO v_cnt
  FROM mcp.users_ro
  WHERE user_id = v_alice_uid AND enabled = TRUE;
  IF v_cnt <> 0 THEN
    RAISE EXCEPTION 'FAIL: disabled t_mcp_alice still matched enabled lookup in mcp.users_ro';
  END IF;

  -- Belt-and-suspenders: even if lifecontext_vault role is set manually, disabled user fails closed across ALL RLS!
  PERFORM pg_catalog.set_config('role', 'lifecontext_vault', true);
  PERFORM pg_catalog.set_config('lifecontext.user_id', v_alice_uid::text, true);
  IF context.my_can_access_vault() THEN
    RAISE EXCEPTION 'FAIL: disabled user retained my_can_access_vault() = TRUE';
  END IF;
  IF context.acting_user() IS NOT NULL THEN
    RAISE EXCEPTION 'FAIL: disabled user retained non-null acting_user()';
  END IF;
  SELECT count(*) INTO v_cnt FROM context.items WHERE id = v_item_id;
  IF v_cnt <> 0 THEN
    RAISE EXCEPTION 'FAIL: disabled user could still read context.items under RLS';
  END IF;
  SELECT count(*) INTO v_cnt FROM context.user_directory;
  IF v_cnt <> 0 THEN
    RAISE EXCEPTION 'FAIL: disabled user could still read context.user_directory';
  END IF;
  SELECT count(*) INTO v_cnt FROM vault.files WHERE item_id = v_item_id;
  IF v_cnt <> 0 THEN
    RAISE EXCEPTION 'FAIL: disabled user could still read vault.files under RLS';
  END IF;

  RAISE NOTICE 'PASS: 04_mcp_proxy_role.sql';
END $$;

ROLLBACK;

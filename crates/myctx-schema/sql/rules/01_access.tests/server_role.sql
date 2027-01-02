-- myctx_runtime Fail-Closed Proxy Role, Static Capability Role Switch,
-- context.acting_user_id()/acting_user() Attribution, mcp.* / ingest.* Mutual Isolation & Instant Kill-Switch

BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/files.sql

-- Seed SQL-managed test users, identity & circle as owner/superuser before switching to proxy
INSERT INTO context.users (username) VALUES ('t_mcp_alice'), ('t_mcp_bob');

INSERT INTO mcp.user_identities (issuer, subject, user_id, email, email_verified)
VALUES ('https://id.example.com', 'sub-t-mcp-alice', context.resolve_user_id('t_mcp_alice'), 'alice@example.com', TRUE);

INSERT INTO context.circles (name, created_by) VALUES ('t_mcp_family', context.resolve_user_id('t_mcp_alice'));
INSERT INTO context.circle_members (circle, user_id, role, invited_by)
VALUES ('t_mcp_family', context.resolve_user_id('t_mcp_bob'), 'write', context.resolve_user_id('t_mcp_alice'));

DO $$
DECLARE
  v_alice_uid   UUID := context.resolve_user_id('t_mcp_alice');
  v_bob_uid     UUID := context.resolve_user_id('t_mcp_bob');
  v_record_id     UUID;
  v_connected_account_id   UUID;
  v_connected_account_id_2 UUID;
  v_triage_key  TEXT;
  v_triage_key2 TEXT;
  v_sess_id     UUID := uuidv7();
  v_tx_id       UUID := uuidv7();
  v_hash_1      BYTEA := sha256('test-web-session-1'::bytea);
  v_csrf_1      BYTEA := sha256('test-csrf-secret-1'::bytea);
  v_tx_hash     BYTEA := sha256('test-auth-tx-1'::bytea);
  v_state_hash  BYTEA := sha256('test-auth-state-1'::bytea);
  v_who_uid     UUID;
  v_who         TEXT;
  v_actor       TEXT;
  v_app         TEXT;
  v_reason      TEXT;
  v_cnt         INTEGER;
  v_blocked     BOOLEAN;
BEGIN
  -- 1. Acting as myctx_runtime session_user directly (identical to real PgPool connection):
  --    MUST fail closed on context.* before role switch.
  SET LOCAL SESSION AUTHORIZATION myctx_runtime;

  IF pg_catalog.has_schema_privilege(current_user, 'context', 'USAGE') THEN
    RAISE EXCEPTION 'FAIL: myctx_runtime unexpectedly has USAGE on schema context';
  END IF;
  IF NOT pg_catalog.has_schema_privilege(current_user, 'mcp', 'USAGE') THEN
    RAISE EXCEPTION 'FAIL: myctx_runtime lacks USAGE on schema mcp';
  END IF;
  IF NOT pg_catalog.pg_has_role(current_user, 'myctx_request', 'SET') THEN
    RAISE EXCEPTION 'FAIL: myctx_runtime lacks SET membership on myctx_request';
  END IF;
  IF NOT pg_catalog.pg_has_role(current_user, 'myctx_request', 'SET') THEN
    RAISE EXCEPTION 'FAIL: myctx_runtime lacks SET membership on myctx_request';
  END IF;

  -- Schema/table ACLs must block all access to context.* before role switch
  v_blocked := FALSE;
  BEGIN
    PERFORM count(*) FROM context.records;
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: myctx_runtime read context.records without switching role';
  END IF;

  v_blocked := FALSE;
  BEGIN
    PERFORM count(*) FROM context.users;
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: myctx_runtime read context.users directly';
  END IF;

  v_blocked := FALSE;
  BEGIN
    PERFORM count(*) FROM context.user_directory;
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: myctx_runtime read context.user_directory directly';
  END IF;

  v_blocked := FALSE;
  BEGIN
    PERFORM count(*) FROM context.record_texts;
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: myctx_runtime read context.record_texts without switching role';
  END IF;

  v_blocked := FALSE;
  BEGIN
    PERFORM count(*) FROM context.record_versions;
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: myctx_runtime read context.record_versions without switching role';
  END IF;

  -- 2. Proxy CAN manage mcp.web_sessions, mcp.auth_transactions, mcp.logout_token_jtis
  --    and append-only mcp.auth_audit_log (SELECT, INSERT ONLY; NO UPDATE/DELETE)
  INSERT INTO mcp.web_sessions (
    id, token_hash, user_id, identity_issuer, identity_subject, upstream_sid,
    csrf_secret, authenticated_at, eligibility_checked_at, last_seen_at,
    idle_expires_at, absolute_expires_at, user_agent
  )
  VALUES (
    v_sess_id, v_hash_1, v_alice_uid, 'https://id.example.com', 'sub-t-mcp-alice', 'sid-1',
    v_csrf_1, now(), now(), now(),
    now() + interval '7 days', now() + interval '30 days', 'test-browser'
  );

  -- Invalid token_hash length rejected by CHECK constraint
  v_blocked := FALSE;
  BEGIN
    INSERT INTO mcp.web_sessions (
      id, token_hash, user_id, identity_issuer, identity_subject,
      csrf_secret, authenticated_at, eligibility_checked_at, last_seen_at,
      idle_expires_at, absolute_expires_at
    )
    VALUES (
      uuidv7(), '\xdeadbeef'::bytea, v_alice_uid, 'https://id.example.com', 'sub-t-mcp-alice',
      v_csrf_1, now(), now(), now(),
      now() + interval '7 days', now() + interval '30 days'
    );
  EXCEPTION WHEN check_violation THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: short token_hash was accepted into mcp.web_sessions';
  END IF;

  -- Sliding update + revoke + delete on mcp.web_sessions
  PERFORM 1 FROM mcp.web_sessions WHERE id = v_sess_id FOR UPDATE;
  UPDATE mcp.web_sessions
  SET last_seen_at = now(), idle_expires_at = now() + interval '7 days'
  WHERE id = v_sess_id;
  DELETE FROM mcp.web_sessions WHERE id = v_sess_id;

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
    RAISE EXCEPTION 'FAIL: myctx_runtime could not SELECT from mcp.users_ro + mcp.user_identities';
  END IF;

  v_blocked := FALSE;
  BEGIN
    INSERT INTO mcp.users_ro (user_id, username, display_name, enabled)
    VALUES (uuidv7(), 'evil_user', 'Evil', TRUE);
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: myctx_runtime was allowed to INSERT into mcp.users_ro';
  END IF;

  v_blocked := FALSE;
  BEGIN
    UPDATE mcp.users_ro SET enabled = FALSE WHERE user_id = v_alice_uid;
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: myctx_runtime was allowed to UPDATE mcp.users_ro';
  END IF;

  v_blocked := FALSE;
  BEGIN
    DELETE FROM mcp.users_ro WHERE user_id = v_alice_uid;
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: myctx_runtime was allowed to DELETE from mcp.users_ro';
  END IF;

  v_blocked := FALSE;
  BEGIN
    INSERT INTO mcp.user_identities (issuer, subject, user_id)
    VALUES ('https://evil.example', 'sub-evil', v_bob_uid);
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: myctx_runtime was allowed to INSERT into mcp.user_identities';
  END IF;

  v_blocked := FALSE;
  BEGIN
    INSERT INTO mcp.user_invites (token_hash, user_id, created_by, expires_at)
    VALUES (sha256('evil'::bytea), v_bob_uid, v_alice_uid, now() + interval '1 hour');
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: myctx_runtime was allowed to INSERT into mcp.user_invites';
  END IF;

  -- 2c. Proxy has RW on mcp.auth_transactions and mcp.logout_token_jtis,
  --     and append-only (SELECT, INSERT ONLY) on mcp.auth_audit_log
  INSERT INTO mcp.auth_transactions (
    id, tx_hash, purpose, provider_id, state_hash, nonce, pkce_verifier,
    return_to, expires_at
  )
  VALUES (
    v_tx_id, v_tx_hash, 'login', 'rauthy', v_state_hash, 'nonce-1', 'verifier-1',
    '/', now() + interval '10 minutes'
  );
  UPDATE mcp.auth_transactions SET consumed_at = now() WHERE id = v_tx_id;
  SELECT count(*) INTO v_cnt FROM mcp.auth_transactions WHERE id = v_tx_id AND consumed_at IS NOT NULL;
  IF v_cnt <> 1 THEN
    RAISE EXCEPTION 'FAIL: myctx_runtime could not read updated mcp.auth_transactions row';
  END IF;
  DELETE FROM mcp.auth_transactions WHERE id = v_tx_id;

  INSERT INTO mcp.logout_token_jtis (issuer, jti, expires_at)
  VALUES ('https://id.example.com', 'jti-bcl-1', now() + interval '1 hour');
  SELECT count(*) INTO v_cnt FROM mcp.logout_token_jtis WHERE issuer = 'https://id.example.com' AND jti = 'jti-bcl-1';
  IF v_cnt <> 1 THEN
    RAISE EXCEPTION 'FAIL: myctx_runtime could not read mcp.logout_token_jtis row';
  END IF;
  DELETE FROM mcp.logout_token_jtis WHERE issuer = 'https://id.example.com' AND jti = 'jti-bcl-1';

  INSERT INTO mcp.auth_audit_log (user_id, action, actor, provider_id, session_id, details)
  VALUES (v_alice_uid, 'session.login', 'console-bff', 'rauthy', v_sess_id, '{"method":"oidc"}'::jsonb);
  SELECT count(*) INTO v_cnt FROM mcp.auth_audit_log WHERE user_id = v_alice_uid AND action = 'session.login';
  IF v_cnt <> 1 THEN
    RAISE EXCEPTION 'FAIL: myctx_runtime could not SELECT inserted mcp.auth_audit_log row';
  END IF;

  v_blocked := FALSE;
  BEGIN
    UPDATE mcp.auth_audit_log SET action = 'tampered' WHERE user_id = v_alice_uid;
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: myctx_runtime was allowed to UPDATE mcp.auth_audit_log';
  END IF;

  v_blocked := FALSE;
  BEGIN
    DELETE FROM mcp.auth_audit_log WHERE user_id = v_alice_uid;
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: myctx_runtime was allowed to DELETE from mcp.auth_audit_log';
  END IF;

  -- 2d. Connected accounts are managed as their owner. 14_connected_accounts.tests covers the row rules.
  PERFORM
    pg_catalog.set_config('role', 'myctx_request', true),
    pg_catalog.set_config('myctx.user_id', v_alice_uid::text, true),
    pg_catalog.set_config('myctx.scopes', 'console:full', true);
  INSERT INTO ingest.connected_accounts (owner_user_id, name, kind, config, login)
  VALUES (
    v_alice_uid,
    'Personal Gmail',
    'imap',
    '{"host":"imap.gmail.com","port":993,"folders":["INBOX"]}'::jsonb,
    decode('02' || repeat('00', 48), 'hex')
  )
  RETURNING id INTO v_connected_account_id;

  INSERT INTO ingest.sync_places (connected_account_id, part, place)
  VALUES (v_connected_account_id, 'INBOX', '{}');

  -- A readable login is refused.
  v_blocked := FALSE;
  BEGIN
    INSERT INTO ingest.connected_accounts (owner_user_id, name, kind, config, login)
    VALUES (v_alice_uid, 'Readable', 'imap', '{}'::jsonb, convert_to(repeat('password', 9), 'UTF8'));
  EXCEPTION WHEN check_violation THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: a readable login was accepted into ingest.connected_accounts';
  END IF;

  -- Invalid kind slug rejected by CHECK constraint
  v_blocked := FALSE;
  BEGIN
    INSERT INTO ingest.connected_accounts (owner_user_id, name, kind, config, login)
    VALUES (v_alice_uid, 'Bad Kind', 'IMAP-Bad!', '{}'::jsonb, decode('02' || repeat('00', 48), 'hex'));
  EXCEPTION WHEN check_violation THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: invalid kind slug was accepted into ingest.connected_accounts';
  END IF;

  -- 2e. SELECT, INSERT, DELETE ONLY (no UPDATE) on ingest.email_triage,
  --     hash-only & connected-account-bound external_key CHECK enforced, plus ON DELETE CASCADE.
  v_triage_key := 'email:' || replace(v_connected_account_id::text, '-', '') || ':0123456789abcdef01234567';
  INSERT INTO ingest.email_triage (owner_user_id, connected_account_id, external_key)
  VALUES (v_alice_uid, v_connected_account_id, v_triage_key);

  -- Idempotent re-dismiss via ON CONFLICT DO NOTHING (zero UPDATE needed)
  INSERT INTO ingest.email_triage (owner_user_id, connected_account_id, external_key)
  VALUES (v_alice_uid, v_connected_account_id, v_triage_key)
  ON CONFLICT (connected_account_id, external_key) DO NOTHING;

  SELECT count(*) INTO v_cnt
  FROM ingest.email_triage
  WHERE owner_user_id = v_alice_uid AND connected_account_id = v_connected_account_id AND external_key = v_triage_key;
  IF v_cnt <> 1 THEN
    RAISE EXCEPTION 'FAIL: myctx_request could not SELECT inserted ingest.email_triage row';
  END IF;

  -- Reject raw/non-hash external_key
  v_blocked := FALSE;
  BEGIN
    INSERT INTO ingest.email_triage (owner_user_id, connected_account_id, external_key)
    VALUES (v_alice_uid, v_connected_account_id, 'Subject: Confidential Bank Statement');
  EXCEPTION WHEN check_violation THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: raw external_key was accepted into ingest.email_triage';
  END IF;

  -- Reject cross-connected-account external_key (valid format, wrong connected_account_id prefix)
  v_blocked := FALSE;
  BEGIN
    INSERT INTO ingest.email_triage (owner_user_id, connected_account_id, external_key)
    VALUES (v_alice_uid, v_connected_account_id, 'email:00000000000000000000000000000000:0123456789abcdef01234567');
  EXCEPTION WHEN check_violation THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: cross-connected-account external_key was accepted into ingest.email_triage';
  END IF;

  -- Reject UPDATE on ingest.email_triage (least-privilege: SELECT, INSERT, DELETE ONLY)
  v_blocked := FALSE;
  BEGIN
    UPDATE ingest.email_triage SET dismissed_at = now() WHERE connected_account_id = v_connected_account_id;
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: myctx_request was allowed to UPDATE ingest.email_triage';
  END IF;

  -- DELETE succeeds for undismiss
  DELETE FROM ingest.email_triage WHERE owner_user_id = v_alice_uid AND connected_account_id = v_connected_account_id AND external_key = v_triage_key;
  SELECT count(*) INTO v_cnt FROM ingest.email_triage WHERE connected_account_id = v_connected_account_id;
  IF v_cnt <> 0 THEN
    RAISE EXCEPTION 'FAIL: myctx_request DELETE from ingest.email_triage did not remove row';
  END IF;

  -- ON DELETE CASCADE removes triage rows when parent connected account is deleted
  INSERT INTO ingest.connected_accounts (owner_user_id, name, kind, config, login)
  VALUES (
    v_alice_uid,
    'Cascade Test Mailbox',
    'imap',
    '{"host":"imap.example.com","port":993,"folders":["INBOX"]}'::jsonb,
    decode('02' || repeat('00', 48), 'hex')
  )
  RETURNING id INTO v_connected_account_id_2;

  v_triage_key2 := 'email:' || replace(v_connected_account_id_2::text, '-', '') || ':abcdef0123456789abcdef01';
  INSERT INTO ingest.email_triage (owner_user_id, connected_account_id, external_key)
  VALUES (v_alice_uid, v_connected_account_id_2, v_triage_key2);

  DELETE FROM ingest.connected_accounts WHERE id = v_connected_account_id_2;
  SELECT count(*) INTO v_cnt FROM ingest.email_triage WHERE connected_account_id = v_connected_account_id_2;
  IF v_cnt <> 0 THEN
    RAISE EXCEPTION 'FAIL: ON DELETE CASCADE did not remove ingest.email_triage rows';
  END IF;

  RESET ROLE;
  PERFORM pg_catalog.set_config('myctx.user_id', '', true);
  PERFORM pg_catalog.set_config('myctx.scopes', '', true);

  -- 3. Atomic 1-RTT user role switch via mcp.users_ro (identical to DbPools::with_read_tx)
  PERFORM
    pg_catalog.set_config('role', 'myctx_request', true),
    pg_catalog.set_config('myctx.user_id', u.user_id::text, true),
    pg_catalog.set_config('myctx.scopes', 'console:full', true),
    pg_catalog.set_config('search_path', 'pg_catalog, context, public', true),
    pg_catalog.set_config('myctx.actor', 'claude-mcp', true),
    pg_catalog.set_config('myctx.reason', 'mcp proxy write test', true)
  FROM mcp.users_ro u
  WHERE u.user_id = v_alice_uid AND u.enabled = TRUE
  LIMIT 1;

  SELECT user_id, username INTO v_who_uid, v_who FROM context.whoami();
  IF v_who_uid <> v_alice_uid OR v_who <> 't_mcp_alice' THEN
    RAISE EXCEPTION 'FAIL: whoami() returned (%, %), expected (%, t_mcp_alice)', v_who_uid, v_who, v_alice_uid;
  END IF;

  -- Mutual isolation: switched capability role CANNOT access mcp.* or context.users!
  IF pg_catalog.has_schema_privilege(current_user, 'mcp', 'USAGE') THEN
    RAISE EXCEPTION 'FAIL: myctx_request unexpectedly has USAGE on schema mcp';
  END IF;

  v_blocked := FALSE;
  BEGIN
    PERFORM count(*) FROM context.users;
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: myctx_request read context.users directly';
  END IF;

  v_blocked := FALSE;
  BEGIN
    PERFORM count(*) FROM mcp.web_sessions;
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: myctx_request read mcp.web_sessions';
  END IF;

  v_blocked := FALSE;
  BEGIN
    PERFORM count(*) FROM mcp.users_ro;
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: myctx_request read mcp.users_ro';
  END IF;

  v_blocked := FALSE;
  BEGIN
    PERFORM count(*) FROM mcp.auth_transactions;
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: myctx_request read mcp.auth_transactions';
  END IF;

  v_blocked := FALSE;
  BEGIN
    PERFORM count(*) FROM mcp.logout_token_jtis;
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: myctx_request read mcp.logout_token_jtis';
  END IF;

  v_blocked := FALSE;
  BEGIN
    PERFORM count(*) FROM mcp.auth_audit_log;
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: myctx_request read mcp.auth_audit_log';
  END IF;

  -- Insert document + check context.acting_user() attribution in tamper-proof audit_log
  v_record_id := context.add_record('document', 't_mcp_alice', 'Alice MCP Note', 'Created via MCP proxy', p_tags => ARRAY['personal', 'mcp']);

  SELECT context.person_name(changed_by), actor_app, change_reason
  INTO v_actor, v_app, v_reason
  FROM context.audit_log
  WHERE record_id = v_record_id AND action = 'INSERT';

  IF v_actor <> 't_mcp_alice' THEN
    RAISE EXCEPTION 'FAIL: audit_log.changed_by was %, expected t_mcp_alice (not proxy/capability role)', v_actor;
  END IF;
  IF v_app <> 'claude-mcp' OR v_reason <> 'mcp proxy write test' THEN
    RAISE EXCEPTION 'FAIL: audit actor/reason mismatch: actor=% reason=%', v_app, v_reason;
  END IF;

  -- Two-statement context.record_versions insert succeeds under switched role
  PERFORM context.add_blob(
    encode(sha256('dummy'::bytea), 'hex'), 5, 'blob:sha256/' || encode(sha256('dummy'::bytea), 'hex')
  );
  PERFORM pg_temp.file(v_record_id, 'scan.pdf', 'application/pdf', encode(sha256('dummy'::bytea), 'hex'), p_description => 'Server blob test');

  -- 4. Switch to t_mcp_bob: cannot see alice's document, files, or mcp.web_sessions
  RESET ROLE;
  PERFORM pg_catalog.set_config('myctx.user_id', '', true);
  PERFORM
    pg_catalog.set_config('role', 'myctx_request', true),
    pg_catalog.set_config('myctx.user_id', v_bob_uid::text, true),
    pg_catalog.set_config('myctx.scopes', 'console:full', true);

  SELECT count(*) INTO v_cnt FROM context.records WHERE id = v_record_id;
  IF v_cnt <> 0 THEN
    RAISE EXCEPTION 'FAIL: t_mcp_bob saw t_mcp_alice document through proxy';
  END IF;

  SELECT count(*) INTO v_cnt FROM pg_temp.files WHERE archived_at IS NULL AND document_id = v_record_id;
  IF v_cnt <> 0 THEN
    RAISE EXCEPTION 'FAIL: t_mcp_bob saw t_mcp_alice file through proxy';
  END IF;

  v_blocked := FALSE;
  BEGIN
    PERFORM count(*) FROM mcp.web_sessions;
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: t_mcp_bob read mcp.web_sessions';
  END IF;

  SELECT count(*) INTO v_cnt FROM ingest.connected_accounts;
  IF v_cnt <> 0 THEN
    RAISE EXCEPTION 'FAIL: t_mcp_bob saw t_mcp_alice connected account through proxy';
  END IF;

  -- 5. RESET ROLE + clear GUCs (end of tx / after_release): returns to myctx_runtime with zero privilege on context.*
  RESET ROLE;
  PERFORM pg_catalog.set_config('myctx.user_id', '', true);
  PERFORM pg_catalog.set_config('myctx.scopes', '', true);

  v_blocked := FALSE;
  BEGIN
    PERFORM count(*) FROM context.records;
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: myctx_runtime retained access to context.records after RESET ROLE';
  END IF;

  -- 6. Instant per-user kill-switch: disabling t_mcp_alice in context.users immediately hides user from enabled lookup
  RESET SESSION AUTHORIZATION;
  UPDATE context.users SET enabled = FALSE WHERE id = v_alice_uid;

  SET LOCAL SESSION AUTHORIZATION myctx_runtime;
  SELECT count(*) INTO v_cnt
  FROM mcp.users_ro
  WHERE user_id = v_alice_uid AND enabled = TRUE;
  IF v_cnt <> 0 THEN
    RAISE EXCEPTION 'FAIL: disabled t_mcp_alice still matched enabled lookup in mcp.users_ro';
  END IF;

  -- Belt-and-suspenders: even if myctx_request + console:full are set manually, disabled user fails closed across ALL RLS!
  PERFORM pg_catalog.set_config('role', 'myctx_request', true);
  PERFORM pg_catalog.set_config('myctx.user_id', v_alice_uid::text, true);
  PERFORM pg_catalog.set_config('myctx.scopes', 'console:full', true);
  IF context.my_is_enabled() THEN
    RAISE EXCEPTION 'FAIL: disabled user retained my_is_enabled() = TRUE';
  END IF;
  IF context.acting_user() IS NOT NULL THEN
    RAISE EXCEPTION 'FAIL: disabled user retained non-null acting_user()';
  END IF;
  SELECT count(*) INTO v_cnt FROM context.records WHERE id = v_record_id;
  IF v_cnt <> 0 THEN
    RAISE EXCEPTION 'FAIL: disabled user could still read context.records under RLS';
  END IF;
  SELECT count(*) INTO v_cnt FROM context.user_directory;
  IF v_cnt <> 0 THEN
    RAISE EXCEPTION 'FAIL: disabled user could still read context.user_directory';
  END IF;
  SELECT count(*) INTO v_cnt FROM context.record_versions;
  IF v_cnt <> 0 THEN
    RAISE EXCEPTION 'FAIL: disabled user could still read context.record_versions under RLS';
  END IF;

END $$;

ROLLBACK;

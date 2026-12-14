-- SQL Test Suite 04: lifecontext_mcp Fail-Closed Proxy Role, SET LOCAL ROLE RLS,
-- context.acting_role() Attribution, mcp.refresh_tokens Mutual Isolation & Instant Kill-Switch
-- Transactional: rolls back cleanly leaving zero rows or roles behind.

BEGIN;

CREATE ROLE t_mcp_alice NOLOGIN;
CREATE ROLE t_mcp_bob   NOLOGIN;

CREATE ROLE t_mcp_proxy
  NOLOGIN
  NOINHERIT
  NOSUPERUSER
  NOCREATEDB
  NOCREATEROLE
  NOBYPASSRLS;

-- User grants (zero grants on schema mcp or ingest!)
GRANT USAGE ON SCHEMA context, vault TO t_mcp_alice, t_mcp_bob;
GRANT SELECT, INSERT, UPDATE ON context.items, context.circles, vault.secrets, vault.files TO t_mcp_alice, t_mcp_bob;
GRANT SELECT, INSERT, UPDATE, DELETE ON
  context.circle_members, context.item_members, context.item_circles
TO t_mcp_alice, t_mcp_bob;
GRANT SELECT ON
  context.audit_log, context.active_items, context.catalog,
  context.expiring_soon, context.recent_changes, context.item_versions,
  vault.active_files, vault.secret_versions
TO t_mcp_alice, t_mcp_bob;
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
TO t_mcp_alice, t_mcp_bob;
GRANT EXECUTE ON FUNCTION vault.log_secret_read(UUID, INTEGER, TEXT, TEXT[]) TO t_mcp_alice, t_mcp_bob;

INSERT INTO context.circles (name, description, auto_co_own, created_by)
VALUES ('t_mcp_family', 'MCP proxy test circle', FALSE, 't_mcp_alice')
ON CONFLICT (name) DO NOTHING;

INSERT INTO context.circle_members (circle, member, role, invited_by)
VALUES
  ('t_mcp_family', 't_mcp_alice', 'owner', 't_mcp_alice'),
  ('t_mcp_family', 't_mcp_bob',   'write', 't_mcp_alice')
ON CONFLICT (circle, member) DO NOTHING;

-- Proxy grants: schema mcp & ingest ONLY + INHERIT FALSE, SET TRUE, ADMIN FALSE for users (ZERO context/vault grants!)
GRANT USAGE ON SCHEMA mcp TO t_mcp_proxy;
GRANT SELECT, INSERT, UPDATE, DELETE ON mcp.refresh_tokens, mcp.oauth_clients TO t_mcp_proxy;
GRANT SELECT ON mcp.users TO t_mcp_proxy;
GRANT USAGE ON SCHEMA ingest TO t_mcp_proxy;
GRANT SELECT, INSERT, UPDATE, DELETE ON ingest.sources, ingest.imap_cursors TO t_mcp_proxy;
GRANT SELECT, INSERT ON ingest.audit_log TO t_mcp_proxy;
GRANT SELECT, INSERT, DELETE ON ingest.email_triage TO t_mcp_proxy;
GRANT t_mcp_alice TO t_mcp_proxy WITH INHERIT FALSE, SET TRUE, ADMIN FALSE;
GRANT t_mcp_bob   TO t_mcp_proxy WITH INHERIT FALSE, SET TRUE, ADMIN FALSE;

-- Seed one test row in mcp.users as owner/superuser before switching to proxy
INSERT INTO mcp.users (rauthy_sub, db_role, enabled)
VALUES ('sub-t-mcp-alice', 't_mcp_alice', TRUE);

DO $$
DECLARE
  v_item_id     UUID;
  v_source_id   UUID;
  v_source_id_2 UUID;
  v_triage_key  TEXT;
  v_triage_key2 TEXT;
  v_family_id   UUID := uuidv7();
  v_hash_1    BYTEA := sha256('test-refresh-token-1'::bytea);
  v_hash_2    BYTEA := sha256('test-refresh-token-2'::bytea);
  v_who       TEXT;
  v_actor     TEXT;
  v_app       TEXT;
  v_reason    TEXT;
  v_cnt       INTEGER;
  v_blocked   BOOLEAN;
BEGIN
  -- 1. Acting as proxy session_user directly (identical to real lifecontext_mcp PgPool connection):
  --    MUST fail closed on context.* and vault.* before role switch.
  SET LOCAL SESSION AUTHORIZATION t_mcp_proxy;

  IF pg_catalog.has_schema_privilege(current_user, 'context', 'USAGE') THEN
    RAISE EXCEPTION 'FAIL: t_mcp_proxy unexpectedly has USAGE on schema context';
  END IF;
  IF pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE') THEN
    RAISE EXCEPTION 'FAIL: t_mcp_proxy unexpectedly has USAGE on schema vault';
  END IF;
  IF NOT pg_catalog.has_schema_privilege(current_user, 'mcp', 'USAGE') THEN
    RAISE EXCEPTION 'FAIL: t_mcp_proxy lacks USAGE on schema mcp';
  END IF;
  IF NOT pg_catalog.pg_has_role(current_user, 't_mcp_alice', 'SET') THEN
    RAISE EXCEPTION 'FAIL: t_mcp_proxy lacks SET membership on t_mcp_alice';
  END IF;

  -- Transitive MEMBER check trap: even though pg_has_role(proxy, space_*, MEMBER) is TRUE,
  -- schema/table ACLs must block all access to context.items & vault.* before role switch!
  v_blocked := FALSE;
  BEGIN
    PERFORM count(*) FROM context.items;
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: t_mcp_proxy read context.items without switching role';
  END IF;

  v_blocked := FALSE;
  BEGIN
    PERFORM count(*) FROM vault.secrets;
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: t_mcp_proxy read vault.secrets without switching role';
  END IF;

  v_blocked := FALSE;
  BEGIN
    PERFORM count(*) FROM vault.files;
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: t_mcp_proxy read vault.files without switching role';
  END IF;

  -- 2. Proxy CAN manage mcp.refresh_tokens (INSERT, SELECT FOR UPDATE, UPDATE, DELETE)
  INSERT INTO mcp.refresh_tokens (token_hash, family_id, rauthy_sub, db_role, client_id, scope, expires_at)
  VALUES (v_hash_1, v_family_id, 'sub-alice-001', 't_mcp_alice', 'claude-lifecontext', 'lifecontext offline_access', now() + interval '30 days');

  -- Invalid token_hash length rejected by CHECK constraint
  v_blocked := FALSE;
  BEGIN
    INSERT INTO mcp.refresh_tokens (token_hash, family_id, rauthy_sub, db_role, client_id, scope, expires_at)
    VALUES ('\xdeadbeef'::bytea, v_family_id, 'sub-alice-001', 't_mcp_alice', 'claude-lifecontext', 'lifecontext', now() + interval '1 day');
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

  INSERT INTO mcp.refresh_tokens (token_hash, family_id, rauthy_sub, db_role, client_id, scope, expires_at)
  VALUES (v_hash_2, v_family_id, 'sub-alice-001', 't_mcp_alice', 'claude-lifecontext', 'lifecontext offline_access', now() + interval '30 days');

  DELETE FROM mcp.refresh_tokens WHERE token_hash = v_hash_1;

  -- 2b. Proxy has SELECT ONLY on mcp.users (INSERT, UPDATE, DELETE all rejected with 42501)
  SELECT count(*) INTO v_cnt FROM mcp.users WHERE rauthy_sub = 'sub-t-mcp-alice' AND db_role = 't_mcp_alice' AND enabled;
  IF v_cnt <> 1 THEN
    RAISE EXCEPTION 'FAIL: t_mcp_proxy could not SELECT from mcp.users';
  END IF;

  v_blocked := FALSE;
  BEGIN
    INSERT INTO mcp.users (rauthy_sub, db_role) VALUES ('sub-evil', 't_mcp_bob');
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: t_mcp_proxy was allowed to INSERT into mcp.users';
  END IF;

  v_blocked := FALSE;
  BEGIN
    UPDATE mcp.users SET enabled = FALSE WHERE rauthy_sub = 'sub-t-mcp-alice';
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: t_mcp_proxy was allowed to UPDATE mcp.users';
  END IF;

  v_blocked := FALSE;
  BEGIN
    DELETE FROM mcp.users WHERE rauthy_sub = 'sub-t-mcp-alice';
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: t_mcp_proxy was allowed to DELETE from mcp.users';
  END IF;

  -- 2c. Proxy has RW on mcp.oauth_clients
  INSERT INTO mcp.oauth_clients (client_id, client_name, redirect_uris, actor)
  VALUES ('dcr_test_client_001', 'Test CLI', ARRAY['http://127.0.0.1:43210/callback'], 'test-cli');

  UPDATE mcp.oauth_clients SET last_used_at = now() WHERE client_id = 'dcr_test_client_001';
  SELECT count(*) INTO v_cnt FROM mcp.oauth_clients WHERE client_id = 'dcr_test_client_001';
  IF v_cnt <> 1 THEN
    RAISE EXCEPTION 'FAIL: t_mcp_proxy could not read inserted mcp.oauth_clients row';
  END IF;
  DELETE FROM mcp.oauth_clients WHERE client_id = 'dcr_test_client_001';

  -- 2d. Proxy CAN manage ingest.sources & ingest.imap_cursors (encrypted credentials stay isolated from users)
  INSERT INTO ingest.sources (owner_role, name, kind, config, credentials_enc, credentials_nonce)
  VALUES (
    't_mcp_alice',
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
    INSERT INTO ingest.sources (owner_role, name, kind, config, credentials_enc, credentials_nonce)
    VALUES ('t_mcp_alice', 'Bad Nonce', 'imap', '{}'::jsonb, '\x0102'::bytea, '\x0102'::bytea);
  EXCEPTION WHEN check_violation THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: short credentials_nonce was accepted into ingest.sources';
  END IF;

  -- Invalid kind slug rejected by CHECK constraint (while valid future snake_case slugs are allowed)
  v_blocked := FALSE;
  BEGIN
    INSERT INTO ingest.sources (owner_role, name, kind, config, credentials_enc, credentials_nonce)
    VALUES ('t_mcp_alice', 'Bad Kind', 'IMAP-Bad!', '{}'::jsonb, '\x0102'::bytea, '\x000102030405060708090a0b'::bytea);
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
    RAISE EXCEPTION 'FAIL: t_mcp_proxy could not SELECT inserted ingest.audit_log row';
  END IF;

  v_blocked := FALSE;
  BEGIN
    UPDATE ingest.audit_log SET action = 'tampered' WHERE source_id = v_source_id;
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: t_mcp_proxy was allowed to UPDATE ingest.audit_log';
  END IF;

  v_blocked := FALSE;
  BEGIN
    DELETE FROM ingest.audit_log WHERE source_id = v_source_id;
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: t_mcp_proxy was allowed to DELETE from ingest.audit_log';
  END IF;

  -- 2f. Proxy has SELECT, INSERT, DELETE ONLY (no UPDATE) on ingest.email_triage,
  --     hash-only & source-bound external_key CHECK enforced, plus ON DELETE CASCADE.
  v_triage_key := 'email:' || replace(v_source_id::text, '-', '') || ':0123456789abcdef01234567';
  INSERT INTO ingest.email_triage (owner_role, source_id, external_key)
  VALUES ('t_mcp_alice', v_source_id, v_triage_key);

  -- Idempotent re-dismiss via ON CONFLICT DO NOTHING (zero UPDATE needed)
  INSERT INTO ingest.email_triage (owner_role, source_id, external_key)
  VALUES ('t_mcp_alice', v_source_id, v_triage_key)
  ON CONFLICT (source_id, external_key) DO NOTHING;

  SELECT count(*) INTO v_cnt
  FROM ingest.email_triage
  WHERE owner_role = 't_mcp_alice' AND source_id = v_source_id AND external_key = v_triage_key;
  IF v_cnt <> 1 THEN
    RAISE EXCEPTION 'FAIL: t_mcp_proxy could not SELECT inserted ingest.email_triage row';
  END IF;

  -- Reject raw/non-hash external_key
  v_blocked := FALSE;
  BEGIN
    INSERT INTO ingest.email_triage (owner_role, source_id, external_key)
    VALUES ('t_mcp_alice', v_source_id, 'Subject: Confidential Bank Statement');
  EXCEPTION WHEN check_violation THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: raw external_key was accepted into ingest.email_triage';
  END IF;

  -- Reject cross-source external_key (valid format, wrong source_id prefix)
  v_blocked := FALSE;
  BEGIN
    INSERT INTO ingest.email_triage (owner_role, source_id, external_key)
    VALUES ('t_mcp_alice', v_source_id, 'email:00000000000000000000000000000000:0123456789abcdef01234567');
  EXCEPTION WHEN check_violation THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: cross-source external_key was accepted into ingest.email_triage';
  END IF;

  -- Reject invalid status value
  v_blocked := FALSE;
  BEGIN
    INSERT INTO ingest.email_triage (owner_role, source_id, external_key, status)
    VALUES ('t_mcp_alice', v_source_id, 'email:' || replace(v_source_id::text, '-', '') || ':fedcba9876543210fedcba98', 'snoozed');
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
    RAISE EXCEPTION 'FAIL: t_mcp_proxy was allowed to UPDATE ingest.email_triage';
  END IF;

  -- DELETE succeeds for undismiss
  DELETE FROM ingest.email_triage WHERE owner_role = 't_mcp_alice' AND source_id = v_source_id AND external_key = v_triage_key;
  SELECT count(*) INTO v_cnt FROM ingest.email_triage WHERE source_id = v_source_id;
  IF v_cnt <> 0 THEN
    RAISE EXCEPTION 'FAIL: t_mcp_proxy DELETE from ingest.email_triage did not remove row';
  END IF;

  -- ON DELETE CASCADE removes triage rows when parent source is deleted
  INSERT INTO ingest.sources (owner_role, name, kind, config, credentials_enc, credentials_nonce)
  VALUES (
    't_mcp_alice',
    'Cascade Test Mailbox',
    'imap',
    '{"host":"imap.example.com","port":993,"folders":["INBOX"]}'::jsonb,
    '\x0102030405060708'::bytea,
    '\x000102030405060708090a0b'::bytea
  )
  RETURNING id INTO v_source_id_2;

  v_triage_key2 := 'email:' || replace(v_source_id_2::text, '-', '') || ':abcdef0123456789abcdef01';
  INSERT INTO ingest.email_triage (owner_role, source_id, external_key)
  VALUES ('t_mcp_alice', v_source_id_2, v_triage_key2);

  DELETE FROM ingest.sources WHERE id = v_source_id_2;
  SELECT count(*) INTO v_cnt FROM ingest.email_triage WHERE source_id = v_source_id_2;
  IF v_cnt <> 0 THEN
    RAISE EXCEPTION 'FAIL: ON DELETE CASCADE did not remove ingest.email_triage rows';
  END IF;

  -- 3. Switch to t_mcp_alice via parameterized set_config('role', ..., true)
  PERFORM pg_catalog.set_config('role', 't_mcp_alice', true);
  PERFORM pg_catalog.set_config('search_path', 'pg_catalog, context, public', true);
  PERFORM pg_catalog.set_config('lifecontext.actor', 'claude-mcp', true);
  PERFORM pg_catalog.set_config('lifecontext.reason', 'mcp proxy write test', true);

  SELECT db_user INTO v_who FROM context.whoami();
  IF v_who <> 't_mcp_alice' THEN
    RAISE EXCEPTION 'FAIL: whoami() returned %, expected t_mcp_alice', v_who;
  END IF;

  -- Mutual isolation: switched user role CANNOT access mcp.refresh_tokens!
  IF pg_catalog.has_schema_privilege(current_user, 'mcp', 'USAGE') THEN
    RAISE EXCEPTION 'FAIL: t_mcp_alice unexpectedly has USAGE on schema mcp';
  END IF;

  v_blocked := FALSE;
  BEGIN
    PERFORM count(*) FROM mcp.refresh_tokens;
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: t_mcp_alice read mcp.refresh_tokens';
  END IF;

  v_blocked := FALSE;
  BEGIN
    PERFORM count(*) FROM mcp.users;
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: t_mcp_alice read mcp.users';
  END IF;

  v_blocked := FALSE;
  BEGIN
    PERFORM count(*) FROM mcp.oauth_clients;
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: t_mcp_alice read mcp.oauth_clients';
  END IF;

  IF pg_catalog.has_schema_privilege(current_user, 'ingest', 'USAGE') THEN
    RAISE EXCEPTION 'FAIL: t_mcp_alice unexpectedly has USAGE on schema ingest';
  END IF;

  v_blocked := FALSE;
  BEGIN
    PERFORM count(*) FROM ingest.sources;
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: t_mcp_alice read ingest.sources';
  END IF;

  v_blocked := FALSE;
  BEGIN
    PERFORM count(*) FROM ingest.imap_cursors;
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: t_mcp_alice read ingest.imap_cursors';
  END IF;

  v_blocked := FALSE;
  BEGIN
    PERFORM count(*) FROM ingest.audit_log;
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: t_mcp_alice read ingest.audit_log';
  END IF;

  v_blocked := FALSE;
  BEGIN
    PERFORM count(*) FROM ingest.email_triage;
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: t_mcp_alice read ingest.email_triage';
  END IF;

  -- Insert item + check context.acting_role() attribution in tamper-proof audit_log
  INSERT INTO context.items (space, title, body, tags)
  VALUES ('t_mcp_alice', 'Alice MCP Note', 'Created via MCP proxy', ARRAY['personal', 'mcp'])
  RETURNING id INTO v_item_id;

  SELECT changed_by, actor_app, change_reason
  INTO v_actor, v_app, v_reason
  FROM context.audit_log
  WHERE item_id = v_item_id AND action = 'INSERT';

  IF v_actor <> 't_mcp_alice' THEN
    RAISE EXCEPTION 'FAIL: audit_log.changed_by was %, expected t_mcp_alice (not proxy/postgres)', v_actor;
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
  PERFORM pg_catalog.set_config('role', 't_mcp_bob', true);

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

  -- 5. RESET ROLE (end of tx / after_release): returns to t_mcp_proxy with zero privilege on context.*
  RESET ROLE;

  v_blocked := FALSE;
  BEGIN
    PERFORM count(*) FROM context.items;
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: t_mcp_proxy retained access to context.items after RESET ROLE';
  END IF;

  -- 6. Instant per-user kill-switch: REVOKE t_mcp_alice FROM t_mcp_proxy
  RESET SESSION AUTHORIZATION;
  REVOKE t_mcp_alice FROM t_mcp_proxy;

  SET LOCAL SESSION AUTHORIZATION t_mcp_proxy;
  IF pg_catalog.pg_has_role(current_user, 't_mcp_alice', 'SET') THEN
    RAISE EXCEPTION 'FAIL: t_mcp_proxy still has SET membership on t_mcp_alice after REVOKE';
  END IF;

  v_blocked := FALSE;
  BEGIN
    PERFORM pg_catalog.set_config('role', 't_mcp_alice', true);
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: t_mcp_proxy switched to t_mcp_alice after REVOKE';
  END IF;

  -- Direct login as t_mcp_alice still works unaffected
  RESET SESSION AUTHORIZATION;
  SET LOCAL ROLE t_mcp_alice;
  SELECT count(*) INTO v_cnt FROM context.items WHERE id = v_item_id;
  IF v_cnt <> 1 THEN
    RAISE EXCEPTION 'FAIL: revoking proxy broke t_mcp_alice direct access';
  END IF;

  RAISE NOTICE 'PASS: 04_mcp_proxy_role.sql';
END $$;

ROLLBACK;

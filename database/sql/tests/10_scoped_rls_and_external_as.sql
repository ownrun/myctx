-- SQL Test Suite 10: External-AS Scoped RLS (10-Table AS RESTRICTIVE Matrix),
-- Write-Requires-Read Scope Lattice, Cross-Schema Scoped Bridges (`document_has_secret`,
-- `vault_parent_document_meta`), Multi-Provider Identity Link/Unlink RPCs, Durable Console
-- Session & Auth Tables, and Legacy Object Removal Verification.

BEGIN;

INSERT INTO context.users (username) VALUES ('sc_alice'), ('sc_bob'), ('sc_carol');

DO $$
DECLARE
  v_alice_uid      UUID := context.resolve_user_id('sc_alice');
  v_bob_uid        UUID := context.resolve_user_id('sc_bob');
  v_carol_uid      UUID := context.resolve_user_id('sc_carol');
  v_priv_secret_id UUID;
  v_priv_plain_id  UUID;
  v_shared_ro_id   UUID;
  v_circle_document_id UUID;
  v_bob_priv_id    UUID;
  v_sess_id_1      UUID := uuidv7();
  v_sess_id_2      UUID := uuidv7();
  v_meta_id        UUID;
  v_meta_space     TEXT;
  v_meta_lvl       SMALLINT;
  v_who_spaces     TEXT[];
  v_who_scopes     TEXT[];
  v_cnt            INTEGER;
  v_rows           INTEGER;
  v_blocked        BOOLEAN;
  v_sqlstate       TEXT;
  v_detail         TEXT;
  v_email          TEXT;
  v_email_verified BOOLEAN;
BEGIN
  -- ==========================================================================
  -- 1. Seed Fixtures Under console:full
  -- ==========================================================================
  SET LOCAL ROLE myctx_vault;
  PERFORM pg_catalog.set_config('myctx.user_id', v_alice_uid::text, true);
  PERFORM pg_catalog.set_config('myctx.scopes', 'console:full', true);
  PERFORM pg_catalog.set_config('myctx.actor', 'suite-08', true);

  INSERT INTO context.circles (name, description, auto_co_own)
  VALUES
    ('sc_home',    'Scoped home circle',    FALSE),
    ('sc_friends', 'Scoped friends circle', FALSE);
  INSERT INTO context.circle_members (circle, user_id, role)
  VALUES ('sc_home', v_bob_uid, 'write');

  -- Alice private document WITH secret + file
  INSERT INTO context.documents (space, title, body, tags)
  VALUES ('sc_alice', 'Alice Vaulted Note', 'Has secret and file', ARRAY['vault'])
  RETURNING id INTO v_priv_secret_id;
  INSERT INTO vault.secrets (document_id, data)
  VALUES (v_priv_secret_id, '{"api_key":"v1:0000000000000000:top-secret-1"}'::jsonb);
  INSERT INTO vault.files (document_id, filename, mime_type, data)
  VALUES (v_priv_secret_id, 'id.pdf', 'application/pdf', decode('255044462d312e34', 'hex'));

  -- Alice private document WITHOUT secret
  INSERT INTO context.documents (space, title, body, tags)
  VALUES ('sc_alice', 'Alice Plain Note', 'No secret attached', ARRAY['plain'])
  RETURNING id INTO v_priv_plain_id;

  -- Link Alice plain note -> Alice vaulted note
  INSERT INTO context.document_links (from_id, to_id, relation, note)
  VALUES (v_priv_plain_id, v_priv_secret_id, 'related_to', 'Initial link');

  -- Alice document shared READ-ONLY with Bob (with secret + file)
  INSERT INTO context.documents (space, title, body)
  VALUES ('sc_alice', 'Shared RO Doc', 'Bob can read only')
  RETURNING id INTO v_shared_ro_id;
  INSERT INTO vault.secrets (document_id, data)
  VALUES (v_shared_ro_id, '{"code":"v1:0000000000000000:RO-SECRET"}'::jsonb);
  INSERT INTO context.document_members (document_id, user_id, role)
  VALUES (v_shared_ro_id, v_bob_uid, 'read');

  -- Bob private document WITH secret (inaccessible to Alice)
  PERFORM pg_catalog.set_config('myctx.user_id', v_bob_uid::text, true);
  INSERT INTO context.documents (space, title, body)
  VALUES ('sc_bob', 'Bob Private Secret Doc', 'Alice must never see')
  RETURNING id INTO v_bob_priv_id;
  INSERT INTO vault.secrets (document_id, data)
  VALUES (v_bob_priv_id, '{"pin":"v1:0000000000000000:9999"}'::jsonb);

  -- ==========================================================================
  -- 2. acting_scopes() & has_scope(TEXT) Write-Requires-Read Lattice
  -- ==========================================================================
  PERFORM pg_catalog.set_config('myctx.user_id', v_alice_uid::text, true);

  -- Empty / whitespace / comma-only GUC -> empty array & all has_scope FALSE
  FOREACH v_email IN ARRAY ARRAY['', '   ', ', ,'] LOOP
    PERFORM pg_catalog.set_config('myctx.scopes', v_email, true);
    IF context.acting_scopes() <> '{}'::TEXT[] THEN
      RAISE EXCEPTION 'FAIL: acting_scopes() for % expected {}, got %', v_email, context.acting_scopes();
    END IF;
    IF context.has_scope('context:read') OR context.has_scope('vault:read') OR context.has_scope('console:full') THEN
      RAISE EXCEPTION 'FAIL: has_scope returned TRUE for empty/blank GUC %', v_email;
    END IF;
  END LOOP;

  -- Bare write-only scopes MUST return FALSE in has_scope (write-requires-read lattice!)
  PERFORM pg_catalog.set_config('myctx.scopes', 'context:write', true);
  IF context.has_scope('context:write') OR context.has_scope('context:read') THEN
    RAISE EXCEPTION 'FAIL: bare context:write satisfied has_scope without context:read';
  END IF;

  PERFORM pg_catalog.set_config('myctx.scopes', 'sharing:write', true);
  IF context.has_scope('sharing:write') OR context.has_scope('context:read') THEN
    RAISE EXCEPTION 'FAIL: bare sharing:write satisfied has_scope without context:read';
  END IF;

  PERFORM pg_catalog.set_config('myctx.scopes', 'vault:write', true);
  IF context.has_scope('vault:write') OR context.has_scope('vault:read') THEN
    RAISE EXCEPTION 'FAIL: bare vault:write satisfied has_scope without vault:read';
  END IF;

  PERFORM pg_catalog.set_config('myctx.scopes', 'sources:write', true);
  IF context.has_scope('sources:write') OR context.has_scope('sources:read') THEN
    RAISE EXCEPTION 'FAIL: bare sources:write satisfied has_scope without sources:read';
  END IF;

  -- Paired write+read succeeds for that domain ONLY
  PERFORM pg_catalog.set_config('myctx.scopes', 'context:read, context:write', true);
  IF NOT context.has_scope('context:read') OR NOT context.has_scope('context:write') THEN
    RAISE EXCEPTION 'FAIL: paired context:read,context:write did not satisfy has_scope';
  END IF;
  IF context.has_scope('sharing:write') OR context.has_scope('vault:read') OR context.has_scope('console:full') THEN
    RAISE EXCEPTION 'FAIL: context:read,context:write over-granted unrelated scopes';
  END IF;

  -- Unknown scope string ALWAYS returns FALSE (even under console:full!)
  PERFORM pg_catalog.set_config('myctx.scopes', 'console:full', true);
  IF NOT context.has_scope('context:read')
     OR NOT context.has_scope('context:write')
     OR NOT context.has_scope('sharing:write')
     OR NOT context.has_scope('vault:read')
     OR NOT context.has_scope('vault:write')
     OR NOT context.has_scope('sources:read')
     OR NOT context.has_scope('sources:write')
     OR NOT context.has_scope('console:full') THEN
    RAISE EXCEPTION 'FAIL: console:full did not satisfy all canonical scopes';
  END IF;
  IF context.has_scope('bogus:scope') OR context.has_scope(NULL) THEN
    RAISE EXCEPTION 'FAIL: has_scope accepted bogus or NULL scope under console:full';
  END IF;

  -- ==========================================================================
  -- 3. Complete 10-Table AS RESTRICTIVE Enforcement Matrix
  -- ==========================================================================
  -- 3a. Empty scopes on myctx_vault -> ZERO rows across ALL 10 RLS tables + user_directory!
  PERFORM pg_catalog.set_config('myctx.scopes', '', true);
  SELECT count(*) INTO v_cnt FROM context.documents;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: empty scopes saw % context.documents', v_cnt; END IF;
  SELECT count(*) INTO v_cnt FROM context.circles;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: empty scopes saw % context.circles', v_cnt; END IF;
  SELECT count(*) INTO v_cnt FROM context.document_links;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: empty scopes saw % context.document_links', v_cnt; END IF;
  SELECT count(*) INTO v_cnt FROM context.circle_members;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: empty scopes saw % context.circle_members', v_cnt; END IF;
  SELECT count(*) INTO v_cnt FROM context.document_members;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: empty scopes saw % context.document_members', v_cnt; END IF;
  SELECT count(*) INTO v_cnt FROM context.document_circles;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: empty scopes saw % context.document_circles', v_cnt; END IF;
  SELECT count(*) INTO v_cnt FROM vault.secrets;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: empty scopes saw % vault.secrets', v_cnt; END IF;
  SELECT count(*) INTO v_cnt FROM vault.files;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: empty scopes saw % vault.files', v_cnt; END IF;
  SELECT count(*) INTO v_cnt FROM vault.secret_versions;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: empty scopes saw % vault.secret_versions', v_cnt; END IF;
  SELECT count(*) INTO v_cnt FROM context.audit_log;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: empty scopes saw % context.audit_log', v_cnt; END IF;
  SELECT count(*) INTO v_cnt FROM context.user_directory;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: empty scopes saw % context.user_directory', v_cnt; END IF;

  SELECT allowed_spaces, active_scopes INTO v_who_spaces, v_who_scopes FROM context.whoami();
  IF v_who_spaces <> '{}'::TEXT[] OR v_who_scopes <> '{}'::TEXT[] THEN
    RAISE EXCEPTION 'FAIL: empty scopes whoami() expected empty spaces/scopes, got % / %', v_who_spaces, v_who_scopes;
  END IF;

  -- 3b. context:read ONLY -> read context tables + context audit_log; ZERO writes; ZERO vault or users audit_log
  RESET ROLE;
  SET LOCAL ROLE myctx_user;
  PERFORM pg_catalog.set_config('myctx.user_id', v_alice_uid::text, true);
  PERFORM pg_catalog.set_config('myctx.scopes', 'context:read', true);

  SELECT count(*) INTO v_cnt FROM context.documents;
  IF v_cnt < 3 THEN RAISE EXCEPTION 'FAIL: context:read saw only % documents', v_cnt; END IF;
  SELECT count(*) INTO v_cnt FROM context.user_directory;
  IF v_cnt < 3 THEN RAISE EXCEPTION 'FAIL: context:read could not read user_directory'; END IF;
  SELECT count(*) INTO v_cnt FROM context.audit_log WHERE table_name = 'context.documents';
  IF v_cnt < 3 THEN RAISE EXCEPTION 'FAIL: context:read could not read context.documents audit rows'; END IF;
  SELECT count(*) INTO v_cnt FROM context.audit_log WHERE table_name IN ('vault.secrets', 'vault.files', 'context.users');
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: context:read saw vault/users audit_log rows (%)', v_cnt; END IF;

  -- All writes blocked under context:read alone
  v_blocked := FALSE;
  BEGIN
    INSERT INTO context.documents (space, title) VALUES ('sc_alice', 'Blocked RO insert');
  EXCEPTION WHEN insufficient_privilege THEN v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: context:read inserted context.documents'; END IF;

  UPDATE context.documents SET body = 'Blocked RO update' WHERE id = v_priv_plain_id;
  GET DIAGNOSTICS v_rows = ROW_COUNT;
  IF v_rows <> 0 THEN RAISE EXCEPTION 'FAIL: context:read updated context.documents'; END IF;

  v_blocked := FALSE;
  BEGIN
    INSERT INTO context.circles (name) VALUES ('sc_ro_blocked');
  EXCEPTION WHEN insufficient_privilege THEN v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: context:read inserted context.circles'; END IF;

  DELETE FROM context.document_links WHERE from_id = v_priv_plain_id;
  GET DIAGNOSTICS v_rows = ROW_COUNT;
  IF v_rows <> 0 THEN RAISE EXCEPTION 'FAIL: context:read deleted context.document_links'; END IF;

  -- 3c. context:read,context:write (NO sharing:write!) ->
  --     CAN write documents, circles (trigger auto-owner!), document_links, AND document_circles narrow initial-space INSERT;
  --     CANNOT update circles or mutate circle_members, document_members, cross-circle document_circles, or UPDATE/DELETE document_circles!
  PERFORM pg_catalog.set_config('myctx.scopes', 'context:read,context:write', true);

  INSERT INTO context.circles (name, description) VALUES ('sc_cw_circle', 'Created under context:write');
  IF (SELECT role FROM context.circle_members WHERE circle = 'sc_cw_circle' AND user_id = context.acting_user_id()) IS DISTINCT FROM 'owner' THEN
    RAISE EXCEPTION 'FAIL: creating circle under context:write did not assign owner';
  END IF;
  -- Archiving, restoring and auto_co_own change who can open the linked documents.
  UPDATE context.circles SET archived_at = now(), auto_co_own = TRUE WHERE name = 'sc_cw_circle';
  GET DIAGNOSTICS v_rows = ROW_COUNT;
  IF v_rows <> 0 THEN RAISE EXCEPTION 'FAIL: context:write updated context.circles without sharing:write'; END IF;

  INSERT INTO context.documents (space, title, body)
  VALUES ('sc_home', 'Created under context:write', 'Home document')
  RETURNING id INTO v_circle_document_id;

  -- Narrow document_circles INSERT exception allows matching document_current_space(document_id) (idempotent ON CONFLICT)
  INSERT INTO context.document_circles (document_id, circle, access)
  VALUES (v_circle_document_id, 'sc_home', 'write')
  ON CONFLICT (document_id, circle) DO NOTHING;

  -- Cross-circle document_circles INSERT MUST fail without sharing:write!
  v_blocked := FALSE;
  BEGIN
    INSERT INTO context.document_circles (document_id, circle, access)
    VALUES (v_circle_document_id, 'sc_friends', 'read');
  EXCEPTION WHEN insufficient_privilege THEN v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: context:write linked document to second circle without sharing:write'; END IF;

  -- A space move changes sharing in either direction, so it needs sharing:write too.
  v_sqlstate := NULL; v_detail := NULL;
  BEGIN
    UPDATE context.documents SET space = 'sc_home' WHERE id = v_priv_plain_id;
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS v_sqlstate = RETURNED_SQLSTATE, v_detail = PG_EXCEPTION_DETAIL;
  END;
  IF v_sqlstate IS DISTINCT FROM '42501' OR v_detail IS DISTINCT FROM 'sharing_scope_required' THEN
    RAISE EXCEPTION 'FAIL: context:write moved document into a circle without sharing:write (%/%)', v_sqlstate, v_detail;
  END IF;
  v_sqlstate := NULL; v_detail := NULL;
  BEGIN
    UPDATE context.documents SET space = 'sc_alice' WHERE id = v_circle_document_id;
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS v_sqlstate = RETURNED_SQLSTATE, v_detail = PG_EXCEPTION_DETAIL;
  END;
  IF v_sqlstate IS DISTINCT FROM '42501' OR v_detail IS DISTINCT FROM 'sharing_scope_required' THEN
    RAISE EXCEPTION 'FAIL: context:write moved document out of a circle without sharing:write (%/%)', v_sqlstate, v_detail;
  END IF;

  -- UPDATE & DELETE on document_circles blocked without sharing:write!
  UPDATE context.document_circles SET access = 'read' WHERE document_id = v_circle_document_id AND circle = 'sc_home';
  GET DIAGNOSTICS v_rows = ROW_COUNT;
  IF v_rows <> 0 THEN RAISE EXCEPTION 'FAIL: context:write updated document_circles without sharing:write'; END IF;

  DELETE FROM context.document_circles WHERE document_id = v_circle_document_id AND circle = 'sc_home';
  GET DIAGNOSTICS v_rows = ROW_COUNT;
  IF v_rows <> 0 THEN RAISE EXCEPTION 'FAIL: context:write deleted document_circles without sharing:write'; END IF;

  -- circle_members & document_members writes blocked without sharing:write!
  v_blocked := FALSE;
  BEGIN
    INSERT INTO context.circle_members (circle, user_id, role) VALUES ('sc_cw_circle', v_carol_uid, 'read');
  EXCEPTION WHEN insufficient_privilege THEN v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: context:write inserted circle_members without sharing:write'; END IF;

  v_blocked := FALSE;
  BEGIN
    INSERT INTO context.document_members (document_id, user_id, role) VALUES (v_priv_plain_id, v_carol_uid, 'read');
  EXCEPTION WHEN insufficient_privilege THEN v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: context:write inserted document_members without sharing:write'; END IF;

  -- 3d. context:read,sharing:write (NO context:write!) ->
  --     CAN update circles and mutate circle_members, document_members, document_circles; CANNOT mutate documents/document_links!
  PERFORM pg_catalog.set_config('myctx.scopes', 'context:read,sharing:write', true);

  UPDATE context.circles SET archived_at = now() WHERE name = 'sc_cw_circle';
  UPDATE context.circles SET archived_at = NULL WHERE name = 'sc_cw_circle';
  GET DIAGNOSTICS v_rows = ROW_COUNT;
  IF v_rows <> 1 THEN RAISE EXCEPTION 'FAIL: sharing:write could not archive and restore a circle'; END IF;

  INSERT INTO context.circle_members (circle, user_id, role) VALUES ('sc_cw_circle', v_carol_uid, 'read');
  UPDATE context.circle_members SET role = 'write' WHERE circle = 'sc_cw_circle' AND user_id = v_carol_uid;
  GET DIAGNOSTICS v_rows = ROW_COUNT;
  IF v_rows <> 1 THEN RAISE EXCEPTION 'FAIL: sharing:write could not update circle_members'; END IF;
  DELETE FROM context.circle_members WHERE circle = 'sc_cw_circle' AND user_id = v_carol_uid;
  GET DIAGNOSTICS v_rows = ROW_COUNT;
  IF v_rows <> 1 THEN RAISE EXCEPTION 'FAIL: sharing:write could not delete circle_members'; END IF;

  INSERT INTO context.document_members (document_id, user_id, role) VALUES (v_priv_plain_id, v_carol_uid, 'read');
  DELETE FROM context.document_members WHERE document_id = v_priv_plain_id AND user_id = v_carol_uid;

  INSERT INTO context.document_circles (document_id, circle, access) VALUES (v_circle_document_id, 'sc_friends', 'read');
  DELETE FROM context.document_circles WHERE document_id = v_circle_document_id AND circle = 'sc_friends';

  v_blocked := FALSE;
  BEGIN
    INSERT INTO context.documents (space, title) VALUES ('sc_alice', 'Blocked sharing-only document');
  EXCEPTION WHEN insufficient_privilege THEN v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: sharing:write inserted context.documents without context:write'; END IF;

  -- 3e. vault:read ONLY on myctx_vault (NO context:read!) ->
  --     CAN read files and file audit rows. Direct secret reads require Console access.
  --     ZERO visibility on context.documents, context.circles, context.user_directory, document_current_space, whoami.allowed_spaces;
  --     ZERO writes on vault.*!
  RESET ROLE;
  SET LOCAL ROLE myctx_vault;
  PERFORM pg_catalog.set_config('myctx.user_id', v_alice_uid::text, true);
  PERFORM pg_catalog.set_config('myctx.scopes', 'vault:read', true);

  SELECT count(*) INTO v_cnt FROM vault.secrets WHERE document_id = v_priv_secret_id;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: vault:read leaked vault.secrets'; END IF;
  SELECT count(*) INTO v_cnt FROM vault.files WHERE document_id = v_priv_secret_id;
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: vault:read could not read vault.files'; END IF;
  SELECT count(*) INTO v_cnt FROM vault.active_files WHERE document_id = v_priv_secret_id;
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: vault:read could not read vault.active_files'; END IF;
  SELECT count(*) INTO v_cnt FROM vault.secret_versions WHERE document_id = v_priv_secret_id;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: vault:read leaked vault.secret_versions'; END IF;

  IF EXISTS (SELECT FROM context.audit_log WHERE table_name = 'vault.secrets') THEN RAISE EXCEPTION 'secret audit leaked'; END IF;

  -- Context tables & user_directory MUST return 0 rows!
  SELECT count(*) INTO v_cnt FROM context.documents;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: vault:read-only saw % context.documents', v_cnt; END IF;
  SELECT count(*) INTO v_cnt FROM context.circles;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: vault:read-only saw % context.circles', v_cnt; END IF;
  SELECT count(*) INTO v_cnt FROM context.user_directory;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: vault:read-only saw % context.user_directory rows', v_cnt; END IF;
  IF context.document_current_space(v_priv_secret_id) IS NOT NULL THEN
    RAISE EXCEPTION 'FAIL: vault:read-only leaked space via context.document_current_space';
  END IF;
  SELECT allowed_spaces, active_scopes INTO v_who_spaces, v_who_scopes FROM context.whoami();
  IF v_who_spaces <> '{}'::TEXT[] OR v_who_scopes <> ARRAY['vault:read'] THEN
    RAISE EXCEPTION 'FAIL: vault:read-only whoami() unexpected: spaces=% scopes=%', v_who_spaces, v_who_scopes;
  END IF;

  -- Branch-aware audit_log: vault:read sees file rows ONLY, ZERO context.* rows!
  SELECT count(*) INTO v_cnt FROM context.audit_log WHERE table_name IN ('vault.secrets', 'vault.files');
  IF v_cnt < 1 THEN RAISE EXCEPTION 'FAIL: vault:read could not see file audit_log rows'; END IF;
  SELECT count(*) INTO v_cnt FROM context.audit_log WHERE table_name NOT IN ('vault.secrets', 'vault.files');
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: vault:read saw non-vault audit_log rows (%)', v_cnt; END IF;

  -- Vault writes blocked under vault:read alone AND under bare vault:write!
  UPDATE vault.secrets SET data = '{"api_key":"v1:0000000000000000:blocked"}'::jsonb WHERE document_id = v_priv_secret_id;
  GET DIAGNOSTICS v_rows = ROW_COUNT;
  IF v_rows <> 0 THEN RAISE EXCEPTION 'FAIL: vault:read updated vault.secrets'; END IF;

  v_blocked := FALSE;
  BEGIN
    INSERT INTO vault.files (document_id, filename, mime_type, data)
    VALUES (v_priv_secret_id, 'nope.pdf', 'application/pdf', decode('255044462d312e34', 'hex'));
  EXCEPTION WHEN insufficient_privilege THEN v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: vault:read inserted vault.files'; END IF;

  PERFORM pg_catalog.set_config('myctx.scopes', 'vault:write', true);
  SELECT count(*) INTO v_cnt FROM vault.secrets WHERE document_id = v_priv_secret_id;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: bare vault:write read vault.secrets without vault:read'; END IF;
  UPDATE vault.secrets SET data = '{"api_key":"v1:0000000000000000:blocked"}'::jsonb WHERE document_id = v_priv_secret_id;
  GET DIAGNOSTICS v_rows = ROW_COUNT;
  IF v_rows <> 0 THEN RAISE EXCEPTION 'FAIL: bare vault:write updated vault.secrets without vault:read'; END IF;

  -- 3f. vault:read,vault:write on myctx_vault -> CAN write files only, STILL sees 0 context.documents!
  PERFORM pg_catalog.set_config('myctx.scopes', 'vault:read,vault:write', true);
  UPDATE vault.secrets SET data = '{"api_key":"v1:0000000000000000:rotated-v2"}'::jsonb WHERE document_id = v_priv_secret_id;
  GET DIAGNOSTICS v_rows = ROW_COUNT;
  IF v_rows <> 0 THEN RAISE EXCEPTION 'FAIL: vault:read,vault:write updated vault.secrets'; END IF;
  SELECT count(*) INTO v_cnt FROM context.documents;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: vault:read,vault:write saw % context.documents', v_cnt; END IF;

  -- ==========================================================================
  -- 4. Cross-Schema Scoped Bridges (`document_has_secret`, `vault_parent_document_meta`)
  --    & `trg_guard_vault_space_move`
  -- ==========================================================================
  -- 4a. context.document_has_secret under myctx_user + context:read
  RESET ROLE;
  SET LOCAL ROLE myctx_user;
  PERFORM pg_catalog.set_config('myctx.user_id', v_alice_uid::text, true);
  PERFORM pg_catalog.set_config('myctx.scopes', 'context:read', true);

  IF NOT context.document_has_secret(v_priv_secret_id) THEN
    RAISE EXCEPTION 'FAIL: document_has_secret returned FALSE for accessible vaulted document';
  END IF;
  IF context.document_has_secret(v_priv_plain_id) THEN
    RAISE EXCEPTION 'FAIL: document_has_secret returned TRUE for plain document without secret';
  END IF;
  IF context.document_has_secret(v_bob_priv_id) THEN
    RAISE EXCEPTION 'FAIL: document_has_secret leaked existence of inaccessible Bob secret!';
  END IF;

  -- myctx_user has ZERO EXECUTE on context.vault_parent_document_meta!
  v_blocked := FALSE;
  BEGIN
    PERFORM * FROM context.vault_parent_document_meta(v_priv_secret_id, FALSE);
  EXCEPTION WHEN insufficient_privilege THEN v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FAIL: myctx_user executed context.vault_parent_document_meta';
  END IF;

  -- 4b. context.vault_parent_document_meta under myctx_vault + vault:read (no context:read!)
  RESET ROLE;
  SET LOCAL ROLE myctx_vault;
  PERFORM pg_catalog.set_config('myctx.user_id', v_alice_uid::text, true);
  PERFORM pg_catalog.set_config('myctx.scopes', 'vault:read', true);

  -- Without context:read, document_has_secret returns FALSE
  IF context.document_has_secret(v_priv_secret_id) THEN
    RAISE EXCEPTION 'FAIL: document_has_secret returned TRUE without context:read scope';
  END IF;

  -- Read check succeeds on accessible document, returns 0 rows for inaccessible document or write check
  SELECT id, space, access_level INTO v_meta_id, v_meta_space, v_meta_lvl
  FROM context.vault_parent_document_meta(v_priv_secret_id, FALSE);
  IF v_meta_id <> v_priv_secret_id OR v_meta_space <> 'sc_alice' OR v_meta_lvl <> 3 THEN
    RAISE EXCEPTION 'FAIL: vault_parent_document_meta read returned unexpected (%, %, %)', v_meta_id, v_meta_space, v_meta_lvl;
  END IF;

  SELECT count(*) INTO v_cnt FROM context.vault_parent_document_meta(v_bob_priv_id, FALSE);
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: vault_parent_document_meta leaked inaccessible Bob document'; END IF;

  SELECT count(*) INTO v_cnt FROM context.vault_parent_document_meta(v_priv_secret_id, TRUE);
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: vault_parent_document_meta(require_write=true) succeeded with vault:read only'; END IF;

  -- Under vault:read,vault:write: Alice (owner) gets row with require_write=true; Bob (read-only on v_shared_ro_id) gets 0 rows!
  PERFORM pg_catalog.set_config('myctx.scopes', 'vault:read,vault:write', true);
  SELECT count(*) INTO v_cnt FROM context.vault_parent_document_meta(v_priv_secret_id, TRUE);
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: vault_parent_document_meta(require_write=true) failed for owner with vault:write'; END IF;

  PERFORM pg_catalog.set_config('myctx.user_id', v_bob_uid::text, true);
  SELECT count(*) INTO v_cnt FROM context.vault_parent_document_meta(v_shared_ro_id, FALSE);
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: vault_parent_document_meta read failed for RO member Bob'; END IF;
  SELECT count(*) INTO v_cnt FROM context.vault_parent_document_meta(v_shared_ro_id, TRUE);
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: vault_parent_document_meta(require_write=true) succeeded for RO member Bob'; END IF;

  -- 4c. trg_guard_vault_space_move: vault:read WITHOUT vault:write MUST block moving vaulted document!
  PERFORM pg_catalog.set_config('myctx.user_id', v_alice_uid::text, true);
  PERFORM pg_catalog.set_config('myctx.scopes', 'context:read,context:write,sharing:write,vault:read', true);

  v_sqlstate := NULL; v_detail := NULL;
  BEGIN
    UPDATE context.documents SET space = 'sc_home' WHERE id = v_priv_secret_id;
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS v_sqlstate = RETURNED_SQLSTATE, v_detail = PG_EXCEPTION_DETAIL;
  END;
  IF v_sqlstate IS DISTINCT FROM '42501' OR v_detail IS DISTINCT FROM 'vault_access_denied' THEN
    RAISE EXCEPTION 'FAIL: moving vaulted document with vault:read only expected 42501/vault_access_denied, got %/%', v_sqlstate, v_detail;
  END IF;

  -- Vault scopes alone do not move a record: sharing:write is required as well.
  PERFORM pg_catalog.set_config('myctx.scopes', 'context:read,context:write,vault:read,vault:write', true);
  v_sqlstate := NULL; v_detail := NULL;
  BEGIN
    UPDATE context.documents SET space = 'sc_home' WHERE id = v_priv_secret_id;
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS v_sqlstate = RETURNED_SQLSTATE, v_detail = PG_EXCEPTION_DETAIL;
  END;
  IF v_sqlstate IS DISTINCT FROM '42501' OR v_detail IS DISTINCT FROM 'sharing_scope_required' THEN
    RAISE EXCEPTION 'FAIL: moved vaulted document without sharing:write (%/%)', v_sqlstate, v_detail;
  END IF;
  PERFORM pg_catalog.set_config('myctx.scopes', 'context:read,context:write,sharing:write,vault:read,vault:write', true);
  UPDATE context.documents SET space = 'sc_home' WHERE id = v_priv_secret_id;

  -- ==========================================================================
  -- 5. mcp.link_oidc_identity & mcp.unlink_oidc_identity + Session Revocation
  -- ==========================================================================
  RESET ROLE;
  PERFORM pg_catalog.set_config('myctx.user_id', '', true);
  PERFORM pg_catalog.set_config('myctx.scopes', '', true);
  SET LOCAL SESSION AUTHORIZATION myctx_mcp;

  -- Link primary identity for Alice and Bob
  PERFORM mcp.link_oidc_identity(v_alice_uid, 'https://idp1.example.com', 'alice-1', 'alice@example.com', TRUE);
  PERFORM mcp.link_oidc_identity(v_bob_uid,   'https://idp1.example.com', 'bob-1',   'bob@example.com',   TRUE);

  -- Link second identity for Alice with unverified email -> stores '' / email_verified=FALSE
  PERFORM mcp.link_oidc_identity(v_alice_uid, 'https://idp2.example.com', 'alice-2', 'unverified@example.com', FALSE);
  SELECT email, email_verified INTO v_email, v_email_verified
  FROM mcp.user_identities WHERE issuer = 'https://idp2.example.com' AND subject = 'alice-2';
  IF v_email <> '' OR v_email_verified THEN
    RAISE EXCEPTION 'FAIL: link_oidc_identity stored unverified email (% / %)', v_email, v_email_verified;
  END IF;

  -- Cross-user (issuer, subject) collision -> 23505/identity_already_linked
  v_sqlstate := NULL; v_detail := NULL;
  BEGIN
    PERFORM mcp.link_oidc_identity(v_alice_uid, 'https://idp1.example.com', 'bob-1', '', FALSE);
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS v_sqlstate = RETURNED_SQLSTATE, v_detail = PG_EXCEPTION_DETAIL;
  END;
  IF v_sqlstate IS DISTINCT FROM '23505' OR v_detail IS DISTINCT FROM 'identity_already_linked' THEN
    RAISE EXCEPTION 'FAIL: cross-user link expected 23505/identity_already_linked, got %/%', v_sqlstate, v_detail;
  END IF;

  -- Cross-user verified email collision -> 23505/verified_email_exists
  v_sqlstate := NULL; v_detail := NULL;
  BEGIN
    PERFORM mcp.link_oidc_identity(v_alice_uid, 'https://idp3.example.com', 'alice-3', 'BOB@example.com', TRUE);
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS v_sqlstate = RETURNED_SQLSTATE, v_detail = PG_EXCEPTION_DETAIL;
  END;
  IF v_sqlstate IS DISTINCT FROM '23505' OR v_detail IS DISTINCT FROM 'verified_email_exists' THEN
    RAISE EXCEPTION 'FAIL: verified email collision on link expected 23505/verified_email_exists, got %/%', v_sqlstate, v_detail;
  END IF;

  -- Seed two web_sessions for Alice (one per identity)
  INSERT INTO mcp.web_sessions (
    id, token_hash, user_id, identity_issuer, identity_subject,
    csrf_secret, authenticated_at, eligibility_checked_at, last_seen_at,
    idle_expires_at, absolute_expires_at
  )
  VALUES
    (v_sess_id_1, sha256('sc-ws-1'::bytea), v_alice_uid, 'https://idp1.example.com', 'alice-1', sha256('k1'::bytea), now(), now(), now(), now() + interval '7 days', now() + interval '30 days'),
    (v_sess_id_2, sha256('sc-ws-2'::bytea), v_alice_uid, 'https://idp2.example.com', 'alice-2', sha256('k2'::bytea), now(), now(), now(), now() + interval '7 days', now() + interval '30 days');

  -- Unlinking nonexistent identity -> 02000/identity_not_found
  v_sqlstate := NULL; v_detail := NULL;
  BEGIN
    PERFORM mcp.unlink_oidc_identity(v_alice_uid, 'https://idp9.example.com', 'missing');
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS v_sqlstate = RETURNED_SQLSTATE, v_detail = PG_EXCEPTION_DETAIL;
  END;
  IF v_sqlstate IS DISTINCT FROM '02000' OR v_detail IS DISTINCT FROM 'identity_not_found' THEN
    RAISE EXCEPTION 'FAIL: missing identity unlink expected 02000/identity_not_found, got %/%', v_sqlstate, v_detail;
  END IF;

  -- Unlink idp2 -> succeeds, revokes v_sess_id_2 ONLY, leaves v_sess_id_1 active!
  PERFORM mcp.unlink_oidc_identity(v_alice_uid, 'https://idp2.example.com', 'alice-2');
  SELECT count(*) INTO v_cnt FROM mcp.web_sessions WHERE id = v_sess_id_2 AND revoked_at IS NOT NULL;
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: unlink_oidc_identity did not revoke matching web_sessions'; END IF;
  SELECT count(*) INTO v_cnt FROM mcp.web_sessions WHERE id = v_sess_id_1 AND revoked_at IS NULL;
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: unlink_oidc_identity revoked unrelated identity session'; END IF;

  -- Unlinking the LAST remaining identity -> 23514/last_identity!
  v_sqlstate := NULL; v_detail := NULL;
  BEGIN
    PERFORM mcp.unlink_oidc_identity(v_alice_uid, 'https://idp1.example.com', 'alice-1');
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS v_sqlstate = RETURNED_SQLSTATE, v_detail = PG_EXCEPTION_DETAIL;
  END;
  IF v_sqlstate IS DISTINCT FROM '23514' OR v_detail IS DISTINCT FROM 'last_identity' THEN
    RAISE EXCEPTION 'FAIL: last identity unlink expected 23514/last_identity, got %/%', v_sqlstate, v_detail;
  END IF;

  -- ==========================================================================
  -- 6. Verify Legacy Broker Tables, Runtime Admin RPCs & Dropped Columns Are Gone
  -- ==========================================================================
  RESET SESSION AUTHORIZATION;

  IF to_regclass('mcp.refresh_tokens') IS NOT NULL OR to_regclass('mcp.oauth_clients') IS NOT NULL THEN
    RAISE EXCEPTION 'FAIL: legacy OAuth broker tables still exist';
  END IF;

  SELECT count(*) INTO v_cnt
  FROM information_schema.columns
  WHERE table_schema = 'context' AND table_name = 'users'
    AND column_name IN ('is_admin', 'can_access_vault');
  IF v_cnt <> 0 THEN
    RAISE EXCEPTION 'FAIL: dropped columns is_admin/can_access_vault still exist on context.users';
  END IF;

  SELECT count(*) INTO v_cnt
  FROM pg_proc p
  JOIN pg_namespace n ON n.oid = p.pronamespace
  WHERE (n.nspname = 'context' AND p.proname IN (
           'admin_list_users', 'admin_create_user', 'admin_update_user',
           'admin_create_invite', 'admin_revoke_invite', 'admin_unlink_identity',
           'revoke_user_sessions', 'my_is_admin', 'my_can_access_vault'
         ))
     OR (n.nspname = 'mcp' AND p.proname = 'bind_legacy_issuer');
  IF v_cnt <> 0 THEN
    RAISE EXCEPTION 'FAIL: % legacy admin/broker function(s) still exist', v_cnt;
  END IF;

  RAISE NOTICE 'PASS: 10_scoped_rls_and_external_as.sql';
END $$;

ROLLBACK;

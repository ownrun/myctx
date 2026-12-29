-- External-AS Scoped RLS (10-Table AS RESTRICTIVE Matrix),
-- Write-Requires-Read Scope Lattice, Multi-Provider Identity Link/Unlink RPCs, Durable Console
-- Session & Auth Tables, and Legacy Object Removal Verification.

BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/files.sql
\ir ../../helpers/blob.sql

INSERT INTO context.users (username) VALUES ('sc_alice'), ('sc_bob'), ('sc_carol');

DO $$
DECLARE
  v_alice_uid      UUID := context.resolve_user_id('sc_alice');
  v_bob_uid        UUID := context.resolve_user_id('sc_bob');
  v_carol_uid      UUID := context.resolve_user_id('sc_carol');
  v_note_id        UUID;
  v_file           UUID;
  v_sha            TEXT;
  v_priv_plain_id  UUID;
  v_shared_ro_id   UUID;
  v_circle_record_id UUID;
  v_bob_priv_id    UUID;
  v_sess_id_1      UUID := uuidv7();
  v_sess_id_2      UUID := uuidv7();
  v_scopes         TEXT;
  v_expected       TEXT;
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
  SET LOCAL ROLE myctx_user;
  PERFORM pg_catalog.set_config('myctx.user_id', v_alice_uid::text, true);
  PERFORM pg_catalog.set_config('myctx.scopes', 'console:full', true);
  PERFORM pg_catalog.set_config('myctx.actor', 'suite-08', true);

  INSERT INTO context.circles (name, description, auto_co_own)
  VALUES
    ('sc_home',    'Scoped home circle',    FALSE),
    ('sc_friends', 'Scoped friends circle', FALSE);
  INSERT INTO context.circle_members (circle, user_id, role)
  VALUES ('sc_home', v_bob_uid, 'write');

  -- Alice private document WITH file
  v_sha := pg_temp.blob(decode('255044462d312e34', 'hex'));
  v_note_id := context.add_record('document', 'sc_alice', 'Alice Note With File', 'Has a file', p_tags => ARRAY['file']);
  v_file := pg_temp.file(v_note_id, 'id.pdf', 'application/pdf', v_sha);

  -- Alice private document WITHOUT file
  v_priv_plain_id := context.add_record('document', 'sc_alice', 'Alice Plain Note', 'No file attached', p_tags => ARRAY['plain']);

  -- Link Alice plain note -> Alice note with file
  INSERT INTO context.record_links (from_id, to_id, relation, note)
  VALUES (v_priv_plain_id, v_note_id, 'related_to', 'Initial link');

  -- Alice document shared READ-ONLY with Bob
  v_shared_ro_id := context.add_record('document', 'sc_alice', 'Shared RO Doc', 'Bob can read only');
  INSERT INTO context.record_members (record_id, user_id, role)
  VALUES (v_shared_ro_id, v_bob_uid, 'read');

  -- Bob private document (inaccessible to Alice)
  PERFORM pg_catalog.set_config('myctx.user_id', v_bob_uid::text, true);
  v_bob_priv_id := context.add_record('document', 'sc_bob', 'Bob Private Doc', 'Alice must never see');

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
  -- 3a. Empty scopes -> ZERO rows across ALL 10 RLS tables + user_directory!
  PERFORM pg_catalog.set_config('myctx.scopes', '', true);
  SELECT count(*) INTO v_cnt FROM context.records;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: empty scopes saw % context.records', v_cnt; END IF;
  SELECT count(*) INTO v_cnt FROM context.circles;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: empty scopes saw % context.circles', v_cnt; END IF;
  SELECT count(*) INTO v_cnt FROM context.record_links;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: empty scopes saw % context.record_links', v_cnt; END IF;
  SELECT count(*) INTO v_cnt FROM context.circle_members;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: empty scopes saw % context.circle_members', v_cnt; END IF;
  SELECT count(*) INTO v_cnt FROM context.record_members;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: empty scopes saw % context.record_members', v_cnt; END IF;
  SELECT count(*) INTO v_cnt FROM context.record_circles;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: empty scopes saw % context.record_circles', v_cnt; END IF;
  SELECT count(*) INTO v_cnt FROM context.record_texts;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: empty scopes saw % context.record_texts', v_cnt; END IF;
  SELECT count(*) INTO v_cnt FROM pg_temp.files;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: empty scopes saw % context.record_versions', v_cnt; END IF;
  SELECT count(*) INTO v_cnt FROM context.audit_log;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: empty scopes saw % context.audit_log', v_cnt; END IF;
  SELECT count(*) INTO v_cnt FROM context.user_directory;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: empty scopes saw % context.user_directory', v_cnt; END IF;

  SELECT allowed_spaces, active_scopes INTO v_who_spaces, v_who_scopes FROM context.whoami();
  IF v_who_spaces <> '{}'::TEXT[] OR v_who_scopes <> '{}'::TEXT[] THEN
    RAISE EXCEPTION 'FAIL: empty scopes whoami() expected empty spaces/scopes, got % / %', v_who_spaces, v_who_scopes;
  END IF;

  -- 3b. context:read ONLY -> read context tables + context audit_log; ZERO writes; ZERO text of files and ZERO file or users audit_log
  RESET ROLE;
  SET LOCAL ROLE myctx_user;
  PERFORM pg_catalog.set_config('myctx.user_id', v_alice_uid::text, true);
  PERFORM pg_catalog.set_config('myctx.scopes', 'context:read', true);

  SELECT count(*) INTO v_cnt FROM context.records;
  IF v_cnt < 3 THEN RAISE EXCEPTION 'FAIL: context:read saw only % documents', v_cnt; END IF;
  SELECT count(*) INTO v_cnt FROM context.user_directory;
  IF v_cnt < 3 THEN RAISE EXCEPTION 'FAIL: context:read could not read user_directory'; END IF;
  SELECT count(*) INTO v_cnt FROM context.audit_log WHERE table_name = 'context.records';
  IF v_cnt < 3 THEN RAISE EXCEPTION 'FAIL: context:read could not read context.records audit rows'; END IF;
  SELECT count(*) INTO v_cnt FROM context.audit_log WHERE record_id = v_file OR table_name = 'context.users';
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: context:read saw file/users audit_log rows (%)', v_cnt; END IF;
  IF NOT EXISTS (SELECT FROM context.records WHERE id = v_file) THEN RAISE EXCEPTION 'FAIL: context:read should find files'; END IF;
  IF EXISTS (SELECT FROM pg_temp.files) OR EXISTS (SELECT FROM context.record_texts WHERE record_id = v_file) THEN
    RAISE EXCEPTION 'FAIL: context:read read a file';
  END IF;

  -- All writes blocked under context:read alone
  v_blocked := FALSE;
  BEGIN
    PERFORM context.add_record('document', 'sc_alice', 'Blocked RO insert');
  EXCEPTION WHEN insufficient_privilege THEN v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: context:read inserted context.records'; END IF;

  v_blocked := FALSE;
  BEGIN
    PERFORM pg_temp.save(v_priv_plain_id, p_body => 'Blocked RO update');
  EXCEPTION WHEN insufficient_privilege THEN v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: context:read saved a document'; END IF;

  v_blocked := FALSE;
  BEGIN
    INSERT INTO context.circles (name) VALUES ('sc_ro_blocked');
  EXCEPTION WHEN insufficient_privilege THEN v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: context:read inserted context.circles'; END IF;

  DELETE FROM context.record_links WHERE from_id = v_priv_plain_id;
  GET DIAGNOSTICS v_rows = ROW_COUNT;
  IF v_rows <> 0 THEN RAISE EXCEPTION 'FAIL: context:read deleted context.record_links'; END IF;

  -- 3c. context:read,context:write (NO sharing:write!) ->
  --     CAN write documents, circles (trigger auto-owner!), record_links, AND record_circles narrow initial-space INSERT;
  --     CANNOT update circles or mutate circle_members, record_members, cross-circle record_circles, or UPDATE/DELETE record_circles!
  PERFORM pg_catalog.set_config('myctx.scopes', 'context:read,context:write', true);

  INSERT INTO context.circles (name, description) VALUES ('sc_cw_circle', 'Created under context:write');
  IF (SELECT role FROM context.circle_members WHERE circle = 'sc_cw_circle' AND user_id = context.acting_user_id()) IS DISTINCT FROM 'owner' THEN
    RAISE EXCEPTION 'FAIL: creating circle under context:write did not assign owner';
  END IF;
  -- Archiving, restoring and auto_co_own change who can open the linked documents.
  UPDATE context.circles SET archived_at = now(), auto_co_own = TRUE WHERE name = 'sc_cw_circle';
  GET DIAGNOSTICS v_rows = ROW_COUNT;
  IF v_rows <> 0 THEN RAISE EXCEPTION 'FAIL: context:write updated context.circles without sharing:write'; END IF;

  v_circle_record_id := context.add_record('document', 'sc_home', 'Created under context:write', 'Home document');

  -- Narrow record_circles INSERT exception allows matching record_current_space(record_id) (idempotent ON CONFLICT)
  INSERT INTO context.record_circles (record_id, circle, access)
  VALUES (v_circle_record_id, 'sc_home', 'write')
  ON CONFLICT (record_id, circle) DO NOTHING;

  -- Cross-circle record_circles INSERT MUST fail without sharing:write!
  v_blocked := FALSE;
  BEGIN
    INSERT INTO context.record_circles (record_id, circle, access)
    VALUES (v_circle_record_id, 'sc_friends', 'read');
  EXCEPTION WHEN insufficient_privilege THEN v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: context:write linked document to second circle without sharing:write'; END IF;

  -- A space move changes sharing in either direction, so it needs sharing:write too.
  v_sqlstate := NULL; v_detail := NULL;
  BEGIN
    UPDATE context.records SET space = 'sc_home' WHERE id = v_priv_plain_id;
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS v_sqlstate = RETURNED_SQLSTATE, v_detail = PG_EXCEPTION_DETAIL;
  END;
  IF v_sqlstate IS DISTINCT FROM '42501' OR v_detail IS DISTINCT FROM 'sharing_scope_required' THEN
    RAISE EXCEPTION 'FAIL: context:write moved document into a circle without sharing:write (%/%)', v_sqlstate, v_detail;
  END IF;
  v_sqlstate := NULL; v_detail := NULL;
  BEGIN
    UPDATE context.records SET space = 'sc_alice' WHERE id = v_circle_record_id;
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS v_sqlstate = RETURNED_SQLSTATE, v_detail = PG_EXCEPTION_DETAIL;
  END;
  IF v_sqlstate IS DISTINCT FROM '42501' OR v_detail IS DISTINCT FROM 'sharing_scope_required' THEN
    RAISE EXCEPTION 'FAIL: context:write moved document out of a circle without sharing:write (%/%)', v_sqlstate, v_detail;
  END IF;

  -- UPDATE & DELETE on record_circles blocked without sharing:write!
  UPDATE context.record_circles SET access = 'read' WHERE record_id = v_circle_record_id AND circle = 'sc_home';
  GET DIAGNOSTICS v_rows = ROW_COUNT;
  IF v_rows <> 0 THEN RAISE EXCEPTION 'FAIL: context:write updated record_circles without sharing:write'; END IF;

  DELETE FROM context.record_circles WHERE record_id = v_circle_record_id AND circle = 'sc_home';
  GET DIAGNOSTICS v_rows = ROW_COUNT;
  IF v_rows <> 0 THEN RAISE EXCEPTION 'FAIL: context:write deleted record_circles without sharing:write'; END IF;

  -- circle_members & record_members writes blocked without sharing:write!
  v_blocked := FALSE;
  BEGIN
    INSERT INTO context.circle_members (circle, user_id, role) VALUES ('sc_cw_circle', v_carol_uid, 'read');
  EXCEPTION WHEN insufficient_privilege THEN v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: context:write inserted circle_members without sharing:write'; END IF;

  v_blocked := FALSE;
  BEGIN
    INSERT INTO context.record_members (record_id, user_id, role) VALUES (v_priv_plain_id, v_carol_uid, 'read');
  EXCEPTION WHEN insufficient_privilege THEN v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: context:write inserted record_members without sharing:write'; END IF;

  -- 3d. context:read,sharing:write (NO context:write!) ->
  --     CAN update circles and mutate circle_members; CANNOT mutate records, record_links, record_members, record_circles!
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

  v_blocked := FALSE;
  BEGIN
    PERFORM context.add_record('document', 'sc_alice', 'Blocked sharing-only document');
  EXCEPTION WHEN insufficient_privilege THEN v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: sharing:write inserted context.records without context:write'; END IF;
  v_blocked := FALSE;
  BEGIN
    INSERT INTO context.record_members (record_id, user_id, role) VALUES (v_priv_plain_id, v_carol_uid, 'read');
  EXCEPTION WHEN insufficient_privilege THEN v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: sharing:write shared a document without context:write'; END IF;

  -- With the right to change documents it shares them, and still no files.
  PERFORM pg_catalog.set_config('myctx.scopes', 'context:read,context:write,sharing:write', true);
  INSERT INTO context.record_members (record_id, user_id, role) VALUES (v_priv_plain_id, v_carol_uid, 'read');
  DELETE FROM context.record_members WHERE record_id = v_priv_plain_id AND user_id = v_carol_uid;
  GET DIAGNOSTICS v_rows = ROW_COUNT;
  IF v_rows <> 1 THEN RAISE EXCEPTION 'FAIL: all rights could not share a document'; END IF;
  INSERT INTO context.record_circles (record_id, circle, access) VALUES (v_circle_record_id, 'sc_friends', 'read');
  DELETE FROM context.record_circles WHERE record_id = v_circle_record_id AND circle = 'sc_friends';
  GET DIAGNOSTICS v_rows = ROW_COUNT;
  IF v_rows <> 1 THEN RAISE EXCEPTION 'FAIL: all rights could not share a document with a circle'; END IF;
  v_blocked := FALSE;
  BEGIN
    INSERT INTO context.record_members (record_id, user_id, role) VALUES (v_file, v_carol_uid, 'read');
  EXCEPTION WHEN insufficient_privilege THEN v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: a file was shared without vault:write'; END IF;

  -- 3e. vault:read ONLY (NO context:read!) ->
  --     CAN find and read files and their audit rows.
  --     ZERO visibility on documents, circles, user_directory, record_current_space of a document, whoami.allowed_spaces;
  --     ZERO writes!
  RESET ROLE;
  SET LOCAL ROLE myctx_user;
  PERFORM pg_catalog.set_config('myctx.user_id', v_alice_uid::text, true);
  PERFORM pg_catalog.set_config('myctx.scopes', 'vault:read', true);

  IF (SELECT array_agg(id) FROM context.records) IS DISTINCT FROM ARRAY[v_file] THEN
    RAISE EXCEPTION 'FAIL: vault:read should find the file and no document';
  END IF;
  IF NOT EXISTS (SELECT FROM context.record_versions WHERE record_id = v_file) OR NOT EXISTS (SELECT FROM context.blobs) THEN
    RAISE EXCEPTION 'FAIL: vault:read could not read the file';
  END IF;
  IF EXISTS (SELECT FROM context.record_texts WHERE record_id <> v_file)
     OR EXISTS (SELECT FROM context.record_versions WHERE record_id <> v_file) THEN
    RAISE EXCEPTION 'FAIL: vault:read read a document';
  END IF;

  -- Circles & user_directory MUST return 0 rows!
  SELECT count(*) INTO v_cnt FROM context.circles;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: vault:read-only saw % context.circles', v_cnt; END IF;
  SELECT count(*) INTO v_cnt FROM context.user_directory;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: vault:read-only saw % context.user_directory rows', v_cnt; END IF;
  IF context.record_current_space(v_note_id) IS NOT NULL THEN
    RAISE EXCEPTION 'FAIL: vault:read-only leaked space via context.record_current_space';
  END IF;
  SELECT allowed_spaces, active_scopes INTO v_who_spaces, v_who_scopes FROM context.whoami();
  IF v_who_spaces <> '{}'::TEXT[] OR v_who_scopes <> ARRAY['vault:read'] THEN
    RAISE EXCEPTION 'FAIL: vault:read-only whoami() unexpected: spaces=% scopes=%', v_who_spaces, v_who_scopes;
  END IF;

  -- Branch-aware audit_log: vault:read sees file rows ONLY
  SELECT count(*) INTO v_cnt FROM context.audit_log WHERE record_id = v_file;
  IF v_cnt < 1 THEN RAISE EXCEPTION 'FAIL: vault:read could not see file audit_log rows'; END IF;
  SELECT count(*) INTO v_cnt FROM context.audit_log WHERE record_id IS DISTINCT FROM v_file;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: vault:read saw other audit_log rows (%)', v_cnt; END IF;

  -- File writes blocked under vault:read alone AND under bare vault:write!
  FOREACH v_email IN ARRAY ARRAY['vault:read', 'vault:write'] LOOP
    PERFORM pg_catalog.set_config('myctx.scopes', v_email, true);
    v_blocked := FALSE;
    BEGIN
      PERFORM context.replace_file(v_file, 1, 'text/plain', v_sha);
    EXCEPTION WHEN insufficient_privilege THEN v_blocked := TRUE;
    END;
    IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: % replaced a file', v_email; END IF;
    v_blocked := FALSE;
    BEGIN
      PERFORM context.add_record('file', 'sc_alice', 'nope.pdf', p_mime => 'application/pdf', p_checksum => v_sha);
    EXCEPTION WHEN insufficient_privilege THEN v_blocked := TRUE;
    END;
    IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: % added a file', v_email; END IF;
    UPDATE context.records SET archived_at = now();
    GET DIAGNOSTICS v_rows = ROW_COUNT;
    IF v_rows <> 0 THEN RAISE EXCEPTION 'FAIL: % archived a file', v_email; END IF;
  END LOOP;

  -- 3f. vault:read,vault:write -> CAN write files only, STILL sees 0 documents!
  PERFORM pg_catalog.set_config('myctx.scopes', 'vault:read,vault:write', true);
  PERFORM context.replace_file(v_file, 1, 'text/plain', v_sha);
  v_blocked := FALSE;
  BEGIN
    PERFORM context.save_record(v_note_id, 1, NULL, NULL, p_body => 'nope');
  EXCEPTION WHEN insufficient_privilege THEN v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: vault:write changed a document'; END IF;
  SELECT count(*) INTO v_cnt FROM context.records WHERE kind = 'document';
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: vault:read,vault:write saw % documents', v_cnt; END IF;

  -- ==========================================================================
  -- 4. Moving a record needs the right to share and to change records of its kind
  -- ==========================================================================
  FOR v_scopes, v_expected IN VALUES
    ('context:read,context:write,sharing:write,vault:read', NULL),
    ('context:read,context:write,vault:read,vault:write', 'sharing_scope_required'),
    ('vault:read,vault:write', 'sharing_scope_required')
  LOOP
    PERFORM pg_catalog.set_config('myctx.scopes', v_scopes, true);
    v_detail := NULL; v_rows := 0;
    BEGIN
      UPDATE context.records SET space = 'sc_home' WHERE id = v_file;
      GET DIAGNOSTICS v_rows = ROW_COUNT;
    EXCEPTION WHEN insufficient_privilege THEN
      GET STACKED DIAGNOSTICS v_detail = PG_EXCEPTION_DETAIL;
    END;
    IF v_rows <> 0 OR v_detail IS DISTINCT FROM v_expected THEN
      RAISE EXCEPTION 'FAIL: moving a file with % changed % rows, detail %', v_scopes, v_rows, v_detail;
    END IF;
  END LOOP;
  PERFORM pg_catalog.set_config('myctx.scopes', 'context:read,sharing:write,vault:read,vault:write', true);
  UPDATE context.records SET space = 'sc_home' WHERE id = v_file;
  GET DIAGNOSTICS v_rows = ROW_COUNT;
  IF v_rows <> 1 THEN RAISE EXCEPTION 'FAIL: all rights could not move a file'; END IF;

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

END $$;

ROLLBACK;

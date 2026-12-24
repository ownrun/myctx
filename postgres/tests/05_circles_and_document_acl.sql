-- SQL Test Suite 05: SQL-Managed Circles, Direct Document Ownership, Iron Ownership Rules,
-- Read/Write/Owner Vault Enforcement, History Privacy, Auto-Detach & Oracle Prevention (RFC 0002)

BEGIN;

INSERT INTO context.users (username) VALUES ('c_alice'), ('c_bob'), ('c_carol'), ('c_guest');

DO $$
DECLARE
  v_alice_uid     UUID := context.resolve_user_id('c_alice');
  v_bob_uid       UUID := context.resolve_user_id('c_bob');
  v_carol_uid     UUID := context.resolve_user_id('c_carol');
  v_guest_uid     UUID := context.resolve_user_id('c_guest');
  v_home_doc      UUID;
  v_priv_doc      UUID;
  v_carol_doc     UUID;
  v_carol_dup_doc UUID;
  v_read_cap_doc  UUID;
  v_ghost_doc     UUID;
  v_cnt           INTEGER;
  v_ver           INTEGER;
  v_space         TEXT;
  v_ext           TEXT;
  v_blocked       BOOLEAN;
BEGIN
  -- ==========================================================================
  -- 1. Circle CRUD, User Collision Guard & Iron Ownership Rules on Circles
  -- ==========================================================================
  SET LOCAL ROLE myctx_vault;
  PERFORM pg_catalog.set_config('myctx.user_id', v_alice_uid::text, true);
  PERFORM pg_catalog.set_config('myctx.scopes', 'console:full', true);
  PERFORM pg_catalog.set_config('myctx.actor', 'acl-test', true);
  PERFORM pg_catalog.set_config('myctx.reason', 'setup circles', true);

  -- Circle name colliding with an existing user MUST be rejected (prevents namespace hijack!)
  v_blocked := FALSE;
  BEGIN
    INSERT INTO context.circles (name, description) VALUES ('c_bob', 'Hijack attempt');
  EXCEPTION WHEN check_violation THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: circle name matching existing user c_bob was allowed'; END IF;

  -- Alice creates c_home (auto_co_own = TRUE) and c_family (auto_co_own = FALSE)
  INSERT INTO context.circles (name, description, auto_co_own)
  VALUES ('c_home', 'Parents joint circle', TRUE);

  -- Creator automatically became owner
  IF context.my_circle_role('c_home') <> 'owner' THEN
    RAISE EXCEPTION 'FAIL: creator did not become owner of c_home';
  END IF;

  -- Last owner CANNOT self-demote or self-remove
  v_blocked := FALSE;
  BEGIN
    UPDATE context.circle_members SET role = 'write' WHERE circle = 'c_home' AND user_id = v_alice_uid;
  EXCEPTION WHEN check_violation THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: last owner was allowed to self-demote on circle'; END IF;

  v_blocked := FALSE;
  BEGIN
    DELETE FROM context.circle_members WHERE circle = 'c_home' AND user_id = v_alice_uid;
  EXCEPTION WHEN check_violation THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: last owner was allowed to self-remove from circle'; END IF;

  -- Add Bob as co-owner of c_home
  INSERT INTO context.circle_members (circle, user_id, role)
  VALUES ('c_home', v_bob_uid, 'owner');

  -- Non-existent user UUID rejected on circle_members INSERT
  v_blocked := FALSE;
  BEGIN
    INSERT INTO context.circle_members (circle, user_id, role)
    VALUES ('c_home', uuidv7(), 'read');
  EXCEPTION WHEN check_violation THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: nonexistent member user_id was allowed in circle_members'; END IF;

  -- Iron Ownership Rule: Alice CANNOT demote or remove co-owner Bob
  UPDATE context.circle_members SET role = 'write' WHERE circle = 'c_home' AND user_id = v_bob_uid;
  GET DIAGNOSTICS v_cnt = ROW_COUNT;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: owner c_alice demoted co-owner c_bob on c_home'; END IF;

  DELETE FROM context.circle_members WHERE circle = 'c_home' AND user_id = v_bob_uid;
  GET DIAGNOSTICS v_cnt = ROW_COUNT;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: owner c_alice removed co-owner c_bob from c_home'; END IF;

  -- Create c_family: alice=owner, bob=owner, carol=write, guest=read
  INSERT INTO context.circles (name, description, auto_co_own)
  VALUES ('c_family', 'Shared family circle', FALSE);
  INSERT INTO context.circle_members (circle, user_id, role) VALUES
    ('c_family', v_bob_uid,   'owner'),
    ('c_family', v_carol_uid, 'write'),
    ('c_family', v_guest_uid, 'read');

  -- Non-owner self-promotion blocked (c_carol CANNOT UPDATE own circle_members row to owner!)
  PERFORM pg_catalog.set_config('myctx.user_id', v_carol_uid::text, true);
  UPDATE context.circle_members SET role = 'owner' WHERE circle = 'c_family' AND user_id = v_carol_uid;
  GET DIAGNOSTICS v_cnt = ROW_COUNT;
  IF v_cnt <> 0 OR context.my_circle_role('c_family') <> 'write' THEN
    RAISE EXCEPTION 'FAIL: write member c_carol self-promoted on c_family';
  END IF;

  -- ==========================================================================
  -- 2. Joint Ownership (auto_co_own = TRUE) & Archiving Circle Preserves Owner Docs
  -- ==========================================================================
  PERFORM pg_catalog.set_config('myctx.user_id', v_alice_uid::text, true);
  INSERT INTO context.documents (space, title, body, tags)
  VALUES ('c_home', 'Oak Street Lease', 'Joint household lease', ARRAY['housing'])
  RETURNING id INTO v_home_doc;

  -- Both alice & bob were automatically stamped as direct owners in document_members
  SELECT count(*) INTO v_cnt FROM context.document_members
  WHERE document_id = v_home_doc AND role = 'owner' AND user_id IN (v_alice_uid, v_bob_uid);
  IF v_cnt <> 2 THEN RAISE EXCEPTION 'FAIL: auto_co_own did not stamp both owners (got %)', v_cnt; END IF;

  -- Neither co-owner can demote or remove the other on the document
  UPDATE context.document_members SET role = 'read' WHERE document_id = v_home_doc AND user_id = v_bob_uid;
  GET DIAGNOSTICS v_cnt = ROW_COUNT;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: alice demoted co-owner bob on doc'; END IF;

  DELETE FROM context.document_members WHERE document_id = v_home_doc AND user_id = v_bob_uid;
  GET DIAGNOSTICS v_cnt = ROW_COUNT;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: alice removed co-owner bob from doc'; END IF;

  -- Archiving c_home blocks new invites AND revokes circle access, yet BOTH co-owners keep doc ownership!
  UPDATE context.circles SET archived_at = now() WHERE name = 'c_home';

  v_blocked := FALSE;
  BEGIN
    INSERT INTO context.circle_members (circle, user_id, role) VALUES ('c_home', v_carol_uid, 'read');
  EXCEPTION WHEN insufficient_privilege OR check_violation THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: invite into archived circle succeeded'; END IF;

  PERFORM pg_catalog.set_config('myctx.user_id', v_bob_uid::text, true);
  IF context.my_document_access(v_home_doc) <> 3 THEN
    RAISE EXCEPTION 'FAIL: co-owner bob lost ownership after c_home archived (got %)', context.my_document_access(v_home_doc);
  END IF;

  -- Unarchive c_home cleanly
  UPDATE context.circles SET archived_at = NULL WHERE name = 'c_home';

  -- ==========================================================================
  -- 3. Voluntary Self-Deassign Revokes ALL Ghost Access (created_by grants ZERO access!)
  -- ==========================================================================
  PERFORM pg_catalog.set_config('myctx.user_id', v_alice_uid::text, true);
  INSERT INTO context.documents (space, title, body)
  VALUES ('c_alice', 'Handover Doc', 'Transferred to bob')
  RETURNING id INTO v_ghost_doc;

  INSERT INTO context.document_members (document_id, user_id, role)
  VALUES (v_ghost_doc, v_bob_uid, 'owner');

  -- Alice voluntarily self-removes as owner (allowed since bob is co-owner)
  DELETE FROM context.document_members WHERE document_id = v_ghost_doc AND user_id = v_alice_uid;

  -- Alice must immediately see 0 rows (ZERO ghost access via created_by!)
  SELECT count(*) INTO v_cnt FROM context.documents WHERE id = v_ghost_doc;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: self-deassigned creator retained ghost SELECT access!'; END IF;

  -- Bob is now sole owner: acl_ready is TRUE & cannot be forged to FALSE, and he CANNOT self-remove!
  PERFORM pg_catalog.set_config('myctx.user_id', v_bob_uid::text, true);

  UPDATE context.documents SET acl_ready = FALSE WHERE id = v_ghost_doc;
  SELECT count(*) INTO v_cnt FROM context.documents WHERE id = v_ghost_doc AND acl_ready = TRUE;
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: user was able to forge acl_ready = FALSE'; END IF;
  v_blocked := FALSE;
  BEGIN
    DELETE FROM context.document_members WHERE document_id = v_ghost_doc AND user_id = v_bob_uid;
  EXCEPTION WHEN check_violation THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: last owner bob was allowed to leave doc'; END IF;

  -- ==========================================================================
  -- 4. Read-Only Enforcement Across Documents, Vault Secrets, Vault Files & Read-Capped Circle Link
  -- ==========================================================================
  PERFORM pg_catalog.set_config('myctx.user_id', v_alice_uid::text, true);

  -- Draft v1..v2 privately + secret v1..v2 privately BEFORE sharing
  PERFORM pg_catalog.set_config('myctx.reason', 'private draft v1', true);
  INSERT INTO context.documents (space, title, body, tags)
  VALUES ('c_alice', 'Private Passport', 'SECRET-PRE-SHARE-DRAFT-V1', ARRAY['passport'])
  RETURNING id INTO v_priv_doc;

  PERFORM pg_catalog.set_config('myctx.reason', 'clean v2 before share', true);
  UPDATE context.documents SET body = 'Clean public metadata Last 4: 9999' WHERE id = v_priv_doc;

  PERFORM pg_catalog.set_config('myctx.reason', 'secret v1', true);
  INSERT INTO vault.secrets (document_id, data)
  VALUES (v_priv_doc, '{"passport":"OLD-V1-NUM"}'::jsonb);

  PERFORM pg_catalog.set_config('myctx.reason', 'secret v2', true);
  UPDATE vault.secrets SET data = '{"passport":"CURR-V2-NUM"}'::jsonb WHERE document_id = v_priv_doc;

  INSERT INTO vault.files (document_id, filename, mime_type, data)
  VALUES (v_priv_doc, 'scan.pdf', 'application/pdf', decode('255044462d312e34', 'hex'));

  -- Direct read-only share to c_guest + direct write share to c_bob
  INSERT INTO context.document_members (document_id, user_id, role) VALUES
    (v_priv_doc, v_guest_uid, 'read'),
    (v_priv_doc, v_bob_uid,   'write');

  -- Also create a read-capped circle link in c_family (even c_carol 'write' and c_bob 'owner' of c_family are capped to 'read'!)
  INSERT INTO context.documents (space, title, body)
  VALUES ('c_alice', 'Read-Only Announcement', 'House rules')
  RETURNING id INTO v_read_cap_doc;

  INSERT INTO context.document_circles (document_id, circle, access)
  VALUES (v_read_cap_doc, 'c_family', 'read');

  -- Also verify 'read' link into auto_co_own circle c_home does NOT promote c_bob to owner!
  INSERT INTO context.document_circles (document_id, circle, access)
  VALUES (v_read_cap_doc, 'c_home', 'read');

  -- Multi-circle search: searching p_space => 'c_family' MUST find personal doc linked to c_family!
  SELECT count(*) INTO v_cnt FROM context.search('House rules', p_space => 'c_family');
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: search(p_space => c_family) missed linked personal doc'; END IF;

  -- Switch to c_guest (direct 'read' on v_priv_doc):
  --   CAN read document, current vault.secrets, vault.files, and call vault.log_secret_read(v2, 'c_alice')
  --   CANNOT update document, INSERT/UPDATE vault.secrets, INSERT/UPDATE vault.files, or see pre-share history!
  PERFORM pg_catalog.set_config('myctx.user_id', v_guest_uid::text, true);
  PERFORM pg_catalog.set_config('myctx.reason', 'guest read check', true);

  IF context.my_document_access_name(v_priv_doc) <> 'read' THEN
    RAISE EXCEPTION 'FAIL: expected read access for c_guest, got %', context.my_document_access_name(v_priv_doc);
  END IF;

  -- Guest CAN read current secret & log valid READ audit
  SELECT count(*) INTO v_cnt FROM vault.secrets WHERE document_id = v_priv_doc;
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: read user c_guest could not SELECT vault.secrets'; END IF;

  PERFORM vault.log_secret_read(v_priv_doc, 2, 'c_alice', ARRAY['passport']);

  -- Guest CANNOT forge vault.log_secret_read for pre-share secret v1 or bogus space!
  v_blocked := FALSE;
  BEGIN
    PERFORM vault.log_secret_read(v_priv_doc, 1, 'c_alice', ARRAY['passport']);
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: forged vault.log_secret_read for pre-share v1 succeeded'; END IF;

  v_blocked := FALSE;
  BEGIN
    PERFORM vault.log_secret_read(v_priv_doc, 2, 'c_family', ARRAY['passport']);
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: forged vault.log_secret_read with wrong space succeeded'; END IF;

  -- History privacy: c_guest sees ZERO pre-share v1/v2 document audit rows (closes v2.old_data leak!) & ZERO pre-share secret_versions!
  SELECT count(*) INTO v_cnt FROM context.audit_log
  WHERE document_id = v_priv_doc AND table_name = 'context.documents';
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: guest saw pre-share document audit_log (v2.old_data leak!), count=%', v_cnt; END IF;

  SELECT count(*) INTO v_cnt FROM vault.secret_versions WHERE document_id = v_priv_doc;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: guest saw pre-share vault.secret_versions, count=%', v_cnt; END IF;

  -- Guest CANNOT mutate document, vault.secrets, or vault.files
  UPDATE context.documents SET body = 'Hacked' WHERE id = v_priv_doc;
  GET DIAGNOSTICS v_cnt = ROW_COUNT;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: read-only user updated context.documents'; END IF;

  UPDATE vault.secrets SET data = '{"passport":"HACKED"}'::jsonb WHERE document_id = v_priv_doc;
  GET DIAGNOSTICS v_cnt = ROW_COUNT;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: read-only user updated vault.secrets'; END IF;

  v_blocked := FALSE;
  BEGIN
    INSERT INTO vault.files (document_id, filename, mime_type, data)
    VALUES (v_priv_doc, 'evil.pdf', 'application/pdf', decode('255044462d312e34', 'hex'));
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: read-only user inserted into vault.files'; END IF;

  UPDATE vault.files SET archived_at = now() WHERE document_id = v_priv_doc;
  GET DIAGNOSTICS v_cnt = ROW_COUNT;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: read-only user archived vault.files'; END IF;

  -- Switch to c_bob (direct 'write' on v_priv_doc; 'read'-capped on v_read_cap_doc):
  PERFORM pg_catalog.set_config('myctx.user_id', v_bob_uid::text, true);

  -- Verify 'read' link on auto_co_own c_home did NOT promote c_bob to owner!
  IF context.my_document_access_name(v_read_cap_doc) <> 'read' THEN
    RAISE EXCEPTION 'FAIL: read-capped circle link did not cap bob to read (got %)', context.my_document_access_name(v_read_cap_doc);
  END IF;

  -- Direct 'write' member CAN edit body on alice's personal doc (space stays 'c_alice') and update secret (v3)
  PERFORM pg_catalog.set_config('myctx.reason', 'post-share edit v3', true);
  UPDATE context.documents SET body = 'Post-share collaborative edit' WHERE id = v_priv_doc
  RETURNING version INTO v_ver;
  IF v_ver <> 3 THEN RAISE EXCEPTION 'FAIL: direct write member could not edit shared personal doc'; END IF;

  UPDATE vault.secrets SET data = '{"passport":"POST-SHARE-V3"}'::jsonb WHERE document_id = v_priv_doc
  RETURNING version INTO v_ver;
  IF v_ver <> 3 THEN RAISE EXCEPTION 'FAIL: direct write member could not update vault.secrets'; END IF;

  -- Direct 'write' non-owner CANNOT archive document or change document space!
  v_blocked := FALSE;
  BEGIN
    UPDATE context.documents SET archived_at = now() WHERE id = v_priv_doc;
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: non-owner write member archived document'; END IF;

  v_blocked := FALSE;
  BEGIN
    UPDATE context.documents SET space = 'c_family' WHERE id = v_priv_doc;
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: non-owner write member changed document space'; END IF;

  -- Now c_guest sees ONLY post-share v3 in document_versions and v3 in vault.secret_versions (still ZERO pre-share!)
  PERFORM pg_catalog.set_config('myctx.user_id', v_guest_uid::text, true);
  SELECT count(*) INTO v_cnt FROM context.document_versions WHERE document_id = v_priv_doc;
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: guest expected exactly 1 post-share document_version (v3), got %', v_cnt; END IF;
  SELECT count(*) INTO v_cnt FROM vault.secret_versions WHERE document_id = v_priv_doc AND version = 3;
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: guest did not see post-share secret v3'; END IF;

  -- ==========================================================================
  -- 5. Removing Circle Member: Owner Retains Access + Auto-Detach + Space Reassignment + Collision Guard
  -- ==========================================================================
  PERFORM pg_catalog.set_config('myctx.user_id', v_carol_uid::text, true);

  -- Seed a colliding external_key in c_carol's personal space first
  INSERT INTO context.documents (space, title, body, external_key)
  VALUES ('c_carol', 'Carol Personal Colliding', 'Personal copy', 'shared-note')
  RETURNING id INTO v_carol_dup_doc;

  -- Carol creates a doc homed in c_family (sole owner = c_carol) with the same external_key 'shared-note'
  INSERT INTO context.documents (space, title, body, external_key)
  VALUES ('c_family', 'Carol Family Note', 'Shared in family', 'shared-note')
  RETURNING id INTO v_carol_doc;

  -- Alice (owner of c_family) removes c_carol from c_family
  PERFORM pg_catalog.set_config('myctx.user_id', v_alice_uid::text, true);
  DELETE FROM context.circle_members WHERE circle = 'c_family' AND user_id = v_carol_uid;

  -- c_carol's sole-owner link in c_family was auto-detached -> alice no longer sees v_carol_doc!
  SELECT count(*) INTO v_cnt FROM context.documents WHERE id = v_carol_doc;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: alice still saw carol sole-owner doc after removing carol from c_family'; END IF;

  -- Carol retains 100% ownership, space was reassigned to 'c_carol', and colliding external_key was disambiguated!
  PERFORM pg_catalog.set_config('myctx.user_id', v_carol_uid::text, true);
  SELECT space, external_key INTO v_space, v_ext FROM context.documents WHERE id = v_carol_doc;
  IF v_space <> 'c_carol' THEN
    RAISE EXCEPTION 'FAIL: detached doc space was %, expected c_carol', v_space;
  END IF;
  IF v_ext NOT LIKE 'shared-note:detached:%' THEN
    RAISE EXCEPTION 'FAIL: colliding external_key was not disambiguated (got %)', v_ext;
  END IF;
  IF context.my_document_access(v_carol_doc) <> 3 THEN
    RAISE EXCEPTION 'FAIL: carol lost ownership of personal doc after removal from c_family';
  END IF;

  -- ==========================================================================
  -- 6. Cross-User Oracle Prevention
  -- ==========================================================================
  PERFORM pg_catalog.set_config('myctx.user_id', v_guest_uid::text, true);

  -- document_current_space returns NULL for unauthorized UUID (v_home_doc)
  IF context.document_current_space(v_home_doc) IS NOT NULL THEN
    RAISE EXCEPTION 'FAIL: document_current_space leaked unauthorized space to c_guest';
  END IF;

  -- my_circles hides c_home from c_guest
  SELECT count(*) INTO v_cnt FROM context.my_circles() WHERE circle = 'c_home';
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: my_circles leaked c_home to non-member c_guest'; END IF;

  -- Internal _document_access_for_user is NOT callable by app roles (42501)
  v_blocked := FALSE;
  BEGIN
    PERFORM context._document_access_for_user(v_home_doc, v_alice_uid);
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: app role was allowed to call internal _document_access_for_user'; END IF;

  -- ==========================================================================
  -- 7. One user cannot choose the external_key another user's saves land on
  -- ==========================================================================
  -- Bob shares a keyed document with Carol, keeps read access and moves it into her space, either
  -- by unlinking the circle himself or by waiting for Carol to leave it.
  FOREACH v_ext IN ARRAY ARRAY['unlinked', 'left'] LOOP
    PERFORM pg_catalog.set_config('myctx.user_id', v_bob_uid::text, true);
    v_space := 'c_plant_' || v_ext;
    INSERT INTO context.circles (name) VALUES (v_space);
    INSERT INTO context.circle_members (circle, user_id, role) VALUES (v_space, v_carol_uid, 'write');
    INSERT INTO context.documents (space, title, external_key) VALUES (v_space, 'Planted', v_ext)
    RETURNING id INTO v_ghost_doc;
    INSERT INTO context.document_members (document_id, user_id, role) VALUES (v_ghost_doc, v_carol_uid, 'owner');
    UPDATE context.document_members SET role = 'read' WHERE document_id = v_ghost_doc AND user_id = v_bob_uid;
    IF v_ext = 'unlinked' THEN
      DELETE FROM context.document_circles WHERE document_id = v_ghost_doc AND circle = v_space;
    ELSE
      PERFORM pg_catalog.set_config('myctx.user_id', v_carol_uid::text, true);
      DELETE FROM context.circle_members WHERE circle = v_space AND user_id = v_carol_uid;
    END IF;

    PERFORM pg_catalog.set_config('myctx.user_id', v_carol_uid::text, true);
    IF NOT EXISTS (
      SELECT FROM context.documents WHERE id = v_ghost_doc AND space = 'c_carol' AND external_key IS NULL
    ) THEN
      RAISE EXCEPTION 'FAIL: planted key % survived the move into another personal space', v_ext;
    END IF;
    INSERT INTO context.documents (space, title, body, external_key) VALUES ('c_carol', 'Private', 'private', v_ext)
    ON CONFLICT (space, external_key) WHERE external_key IS NOT NULL AND archived_at IS NULL
    DO UPDATE SET body = EXCLUDED.body
    RETURNING id INTO v_carol_doc;
    PERFORM pg_catalog.set_config('myctx.user_id', v_bob_uid::text, true);
    IF NOT EXISTS (SELECT FROM context.documents WHERE id = v_ghost_doc) THEN
      RAISE EXCEPTION 'FAIL: bob lost his own read access, so the check below proves nothing';
    END IF;
    IF EXISTS (SELECT FROM context.documents WHERE id = v_carol_doc OR body = 'private') THEN
      RAISE EXCEPTION 'FAIL: carol''s private save under key % reached bob', v_ext;
    END IF;
  END LOOP;

  -- A writer on one of Carol's documents can edit it but not set its key. The refusal comes before
  -- the unique index, so it does not reveal which keys Carol uses.
  PERFORM pg_catalog.set_config('myctx.user_id', v_carol_uid::text, true);
  INSERT INTO context.documents (space, title, external_key) VALUES ('c_carol', 'Shared for edits', 'carol-own')
  RETURNING id INTO v_ghost_doc;
  INSERT INTO context.document_members (document_id, user_id, role) VALUES (v_ghost_doc, v_bob_uid, 'write');
  PERFORM pg_catalog.set_config('myctx.user_id', v_bob_uid::text, true);
  UPDATE context.documents SET body = 'edited by bob' WHERE id = v_ghost_doc;
  FOREACH v_ext IN ARRAY ARRAY['diary', 'left'] LOOP
    v_blocked := FALSE;
    BEGIN
      UPDATE context.documents SET external_key = v_ext WHERE id = v_ghost_doc;
    EXCEPTION WHEN insufficient_privilege THEN
      v_blocked := TRUE;
    END;
    IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: a writer set key % in another personal space', v_ext; END IF;
  END LOOP;
  PERFORM pg_catalog.set_config('myctx.user_id', v_carol_uid::text, true);
  UPDATE context.documents SET external_key = 'carol-renamed' WHERE id = v_ghost_doc;
  IF NOT FOUND THEN RAISE EXCEPTION 'FAIL: carol could not change a key in her own space'; END IF;

  RAISE NOTICE 'PASS: 05_circles_and_document_acl.sql';
END $$;

ROLLBACK;

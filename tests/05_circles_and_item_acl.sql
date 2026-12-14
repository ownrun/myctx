-- SQL Test Suite 05: SQL-Managed Circles, Direct Document Ownership, Iron Ownership Rules,
-- Read/Write/Owner Vault Enforcement, History Privacy, Auto-Detach & Oracle Prevention (RFC 0002)
-- Transactional: rolls back cleanly leaving zero rows or roles behind.

BEGIN;

CREATE ROLE c_alice   NOLOGIN;
CREATE ROLE c_bob     NOLOGIN;
CREATE ROLE c_carol   NOLOGIN;
CREATE ROLE c_guest   NOLOGIN;

GRANT USAGE ON SCHEMA context, vault TO c_alice, c_bob, c_carol, c_guest;
GRANT SELECT, INSERT, UPDATE ON context.items, context.circles, vault.secrets, vault.files TO c_alice, c_bob, c_carol, c_guest;
GRANT SELECT, INSERT, UPDATE, DELETE ON
  context.circle_members, context.item_members, context.item_circles
TO c_alice, c_bob, c_carol, c_guest;
GRANT SELECT ON
  context.audit_log, context.active_items, context.catalog,
  context.expiring_soon, context.recent_changes, context.item_versions,
  vault.active_files, vault.secret_versions
TO c_alice, c_bob, c_carol, c_guest;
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
TO c_alice, c_bob, c_carol, c_guest;
GRANT EXECUTE ON FUNCTION vault.log_secret_read(UUID, INTEGER, TEXT, TEXT[]) TO c_alice, c_bob, c_carol, c_guest;

DO $$
DECLARE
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
  -- 1. Circle CRUD, Role Collision Guard & Iron Ownership Rules on Circles
  -- ==========================================================================
  SET LOCAL ROLE c_alice;
  PERFORM set_config('lifecontext.actor', 'acl-test', true);
  PERFORM set_config('lifecontext.reason', 'setup circles', true);

  -- Circle name colliding with an existing DB role MUST be rejected (prevents namespace hijack!)
  v_blocked := FALSE;
  BEGIN
    INSERT INTO context.circles (name, description) VALUES ('c_bob', 'Hijack attempt');
  EXCEPTION WHEN check_violation THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: circle name matching existing role c_bob was allowed'; END IF;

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
    UPDATE context.circle_members SET role = 'write' WHERE circle = 'c_home' AND member = 'c_alice';
  EXCEPTION WHEN check_violation THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: last owner was allowed to self-demote on circle'; END IF;

  v_blocked := FALSE;
  BEGIN
    DELETE FROM context.circle_members WHERE circle = 'c_home' AND member = 'c_alice';
  EXCEPTION WHEN check_violation THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: last owner was allowed to self-remove from circle'; END IF;

  -- Add Bob as co-owner of c_home
  INSERT INTO context.circle_members (circle, member, role)
  VALUES ('c_home', 'c_bob', 'owner');

  -- Non-existent role rejected on circle_members INSERT
  v_blocked := FALSE;
  BEGIN
    INSERT INTO context.circle_members (circle, member, role)
    VALUES ('c_home', 'no_such_user_xyz', 'read');
  EXCEPTION WHEN check_violation THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: nonexistent member role was allowed in circle_members'; END IF;

  -- Iron Ownership Rule: Alice CANNOT demote or remove co-owner Bob
  UPDATE context.circle_members SET role = 'write' WHERE circle = 'c_home' AND member = 'c_bob';
  GET DIAGNOSTICS v_cnt = ROW_COUNT;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: owner c_alice demoted co-owner c_bob on c_home'; END IF;

  DELETE FROM context.circle_members WHERE circle = 'c_home' AND member = 'c_bob';
  GET DIAGNOSTICS v_cnt = ROW_COUNT;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: owner c_alice removed co-owner c_bob from c_home'; END IF;

  -- Create c_family: alice=owner, bob=owner, carol=write, guest=read
  INSERT INTO context.circles (name, description, auto_co_own)
  VALUES ('c_family', 'Shared family circle', FALSE);
  INSERT INTO context.circle_members (circle, member, role) VALUES
    ('c_family', 'c_bob',   'owner'),
    ('c_family', 'c_carol', 'write'),
    ('c_family', 'c_guest', 'read');

  -- Non-owner self-promotion blocked (c_carol CANNOT UPDATE own circle_members row to owner!)
  RESET ROLE;
  SET LOCAL ROLE c_carol;
  UPDATE context.circle_members SET role = 'owner' WHERE circle = 'c_family' AND member = 'c_carol';
  GET DIAGNOSTICS v_cnt = ROW_COUNT;
  IF v_cnt <> 0 OR context.my_circle_role('c_family') <> 'write' THEN
    RAISE EXCEPTION 'FAIL: write member c_carol self-promoted on c_family';
  END IF;

  -- ==========================================================================
  -- 2. Joint Ownership (auto_co_own = TRUE) & Archiving Circle Preserves Owner Docs
  -- ==========================================================================
  RESET ROLE;
  SET LOCAL ROLE c_alice;
  INSERT INTO context.items (space, title, body, tags)
  VALUES ('c_home', 'Oak Street Lease', 'Joint household lease', ARRAY['housing'])
  RETURNING id INTO v_home_doc;

  -- Both alice & bob were automatically stamped as direct owners in item_members
  SELECT count(*) INTO v_cnt FROM context.item_members
  WHERE item_id = v_home_doc AND role = 'owner' AND member IN ('c_alice', 'c_bob');
  IF v_cnt <> 2 THEN RAISE EXCEPTION 'FAIL: auto_co_own did not stamp both owners (got %)', v_cnt; END IF;

  -- Neither co-owner can demote or remove the other on the document
  UPDATE context.item_members SET role = 'read' WHERE item_id = v_home_doc AND member = 'c_bob';
  GET DIAGNOSTICS v_cnt = ROW_COUNT;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: alice demoted co-owner bob on doc'; END IF;

  DELETE FROM context.item_members WHERE item_id = v_home_doc AND member = 'c_bob';
  GET DIAGNOSTICS v_cnt = ROW_COUNT;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: alice removed co-owner bob from doc'; END IF;

  -- Archiving c_home blocks new invites AND revokes circle access, yet BOTH co-owners keep doc ownership!
  UPDATE context.circles SET archived_at = now() WHERE name = 'c_home';

  v_blocked := FALSE;
  BEGIN
    INSERT INTO context.circle_members (circle, member, role) VALUES ('c_home', 'c_carol', 'read');
  EXCEPTION WHEN insufficient_privilege OR check_violation THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: invite into archived circle succeeded'; END IF;

  RESET ROLE;
  SET LOCAL ROLE c_bob;
  IF context.my_item_access(v_home_doc) <> 3 THEN
    RAISE EXCEPTION 'FAIL: co-owner bob lost ownership after c_home archived (got %)', context.my_item_access(v_home_doc);
  END IF;

  -- Unarchive c_home cleanly
  UPDATE context.circles SET archived_at = NULL WHERE name = 'c_home';

  -- ==========================================================================
  -- 3. Voluntary Self-Deassign Revokes ALL Ghost Access (created_by grants ZERO access!)
  -- ==========================================================================
  RESET ROLE;
  SET LOCAL ROLE c_alice;
  INSERT INTO context.items (space, title, body)
  VALUES ('c_alice', 'Handover Doc', 'Transferred to bob')
  RETURNING id INTO v_ghost_doc;

  INSERT INTO context.item_members (item_id, member, role)
  VALUES (v_ghost_doc, 'c_bob', 'owner');

  -- Alice voluntarily self-removes as owner (allowed since bob is co-owner)
  DELETE FROM context.item_members WHERE item_id = v_ghost_doc AND member = 'c_alice';

  -- Alice must immediately see 0 rows (ZERO ghost access via created_by!)
  SELECT count(*) INTO v_cnt FROM context.items WHERE id = v_ghost_doc;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: self-deassigned creator retained ghost SELECT access!'; END IF;

  -- Bob is now sole owner: acl_ready is TRUE & cannot be forged to FALSE, and he CANNOT self-remove!
  RESET ROLE;
  SET LOCAL ROLE c_bob;

  UPDATE context.items SET acl_ready = FALSE WHERE id = v_ghost_doc;
  SELECT count(*) INTO v_cnt FROM context.items WHERE id = v_ghost_doc AND acl_ready = TRUE;
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: user was able to forge acl_ready = FALSE'; END IF;
  v_blocked := FALSE;
  BEGIN
    DELETE FROM context.item_members WHERE item_id = v_ghost_doc AND member = 'c_bob';
  EXCEPTION WHEN check_violation THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: last owner bob was allowed to leave doc'; END IF;

  -- ==========================================================================
  -- 4. Read-Only Enforcement Across Items, Vault Secrets, Vault Files & Read-Capped Circle Link
  -- ==========================================================================
  RESET ROLE;
  SET LOCAL ROLE c_alice;

  -- Draft v1..v2 privately + secret v1..v2 privately BEFORE sharing
  PERFORM set_config('lifecontext.reason', 'private draft v1', true);
  INSERT INTO context.items (space, title, body, tags)
  VALUES ('c_alice', 'Private Passport', 'SECRET-PRE-SHARE-DRAFT-V1', ARRAY['passport'])
  RETURNING id INTO v_priv_doc;

  PERFORM set_config('lifecontext.reason', 'clean v2 before share', true);
  UPDATE context.items SET body = 'Clean public metadata Last 4: 9999' WHERE id = v_priv_doc;

  PERFORM set_config('lifecontext.reason', 'secret v1', true);
  INSERT INTO vault.secrets (item_id, data)
  VALUES (v_priv_doc, '{"passport":"OLD-V1-NUM"}'::jsonb);

  PERFORM set_config('lifecontext.reason', 'secret v2', true);
  UPDATE vault.secrets SET data = '{"passport":"CURR-V2-NUM"}'::jsonb WHERE item_id = v_priv_doc;

  INSERT INTO vault.files (item_id, filename, mime_type, data)
  VALUES (v_priv_doc, 'scan.pdf', 'application/pdf', decode('255044462d312e34', 'hex'));

  -- Direct read-only share to c_guest + direct write share to c_bob
  INSERT INTO context.item_members (item_id, member, role) VALUES
    (v_priv_doc, 'c_guest', 'read'),
    (v_priv_doc, 'c_bob',   'write');

  -- Also create a read-capped circle link in c_family (even c_carol 'write' and c_bob 'owner' of c_family are capped to 'read'!)
  INSERT INTO context.items (space, title, body)
  VALUES ('c_alice', 'Read-Only Announcement', 'House rules')
  RETURNING id INTO v_read_cap_doc;

  INSERT INTO context.item_circles (item_id, circle, access)
  VALUES (v_read_cap_doc, 'c_family', 'read');

  -- Also verify 'read' link into auto_co_own circle c_home does NOT promote c_bob to owner!
  INSERT INTO context.item_circles (item_id, circle, access)
  VALUES (v_read_cap_doc, 'c_home', 'read');

  -- Multi-circle search: searching p_space => 'c_family' MUST find personal doc linked to c_family!
  SELECT count(*) INTO v_cnt FROM context.search('House rules', p_space => 'c_family');
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: search(p_space => c_family) missed linked personal doc'; END IF;

  -- Switch to c_guest (direct 'read' on v_priv_doc):
  --   CAN read item, current vault.secrets, vault.files, and call vault.log_secret_read(v2, 'c_alice')
  --   CANNOT update item, INSERT/UPDATE vault.secrets, INSERT/UPDATE vault.files, or see pre-share history!
  RESET ROLE;
  SET LOCAL ROLE c_guest;
  PERFORM set_config('lifecontext.reason', 'guest read check', true);

  IF context.my_item_access_name(v_priv_doc) <> 'read' THEN
    RAISE EXCEPTION 'FAIL: expected read access for c_guest, got %', context.my_item_access_name(v_priv_doc);
  END IF;

  -- Guest CAN read current secret & log valid READ audit
  SELECT count(*) INTO v_cnt FROM vault.secrets WHERE item_id = v_priv_doc;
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

  -- History privacy: c_guest sees ZERO pre-share v1/v2 item audit rows (closes v2.old_data leak!) & ZERO pre-share secret_versions!
  SELECT count(*) INTO v_cnt FROM context.audit_log
  WHERE item_id = v_priv_doc AND table_name = 'context.items';
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: guest saw pre-share item audit_log (v2.old_data leak!), count=%', v_cnt; END IF;

  SELECT count(*) INTO v_cnt FROM vault.secret_versions WHERE item_id = v_priv_doc;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: guest saw pre-share vault.secret_versions, count=%', v_cnt; END IF;

  -- Guest CANNOT mutate item, vault.secrets, or vault.files
  UPDATE context.items SET body = 'Hacked' WHERE id = v_priv_doc;
  GET DIAGNOSTICS v_cnt = ROW_COUNT;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: read-only user updated context.items'; END IF;

  UPDATE vault.secrets SET data = '{"passport":"HACKED"}'::jsonb WHERE item_id = v_priv_doc;
  GET DIAGNOSTICS v_cnt = ROW_COUNT;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: read-only user updated vault.secrets'; END IF;

  v_blocked := FALSE;
  BEGIN
    INSERT INTO vault.files (item_id, filename, mime_type, data)
    VALUES (v_priv_doc, 'evil.pdf', 'application/pdf', decode('255044462d312e34', 'hex'));
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: read-only user inserted into vault.files'; END IF;

  UPDATE vault.files SET archived_at = now() WHERE item_id = v_priv_doc;
  GET DIAGNOSTICS v_cnt = ROW_COUNT;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: read-only user archived vault.files'; END IF;

  -- Switch to c_bob (direct 'write' on v_priv_doc; 'read'-capped on v_read_cap_doc):
  RESET ROLE;
  SET LOCAL ROLE c_bob;

  -- Verify 'read' link on auto_co_own c_home did NOT promote c_bob to owner!
  IF context.my_item_access_name(v_read_cap_doc) <> 'read' THEN
    RAISE EXCEPTION 'FAIL: read-capped circle link did not cap bob to read (got %)', context.my_item_access_name(v_read_cap_doc);
  END IF;

  -- Direct 'write' member CAN edit body on alice's personal doc (space stays 'c_alice') and update secret (v3)
  PERFORM set_config('lifecontext.reason', 'post-share edit v3', true);
  UPDATE context.items SET body = 'Post-share collaborative edit' WHERE id = v_priv_doc
  RETURNING version INTO v_ver;
  IF v_ver <> 3 THEN RAISE EXCEPTION 'FAIL: direct write member could not edit shared personal doc'; END IF;

  UPDATE vault.secrets SET data = '{"passport":"POST-SHARE-V3"}'::jsonb WHERE item_id = v_priv_doc
  RETURNING version INTO v_ver;
  IF v_ver <> 3 THEN RAISE EXCEPTION 'FAIL: direct write member could not update vault.secrets'; END IF;

  -- Direct 'write' non-owner CANNOT archive item or change item space!
  v_blocked := FALSE;
  BEGIN
    UPDATE context.items SET archived_at = now() WHERE id = v_priv_doc;
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: non-owner write member archived item'; END IF;

  v_blocked := FALSE;
  BEGIN
    UPDATE context.items SET space = 'c_family' WHERE id = v_priv_doc;
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: non-owner write member changed item space'; END IF;

  -- Now c_guest sees ONLY post-share v3 in item_versions and v3 in vault.secret_versions (still ZERO pre-share!)
  RESET ROLE;
  SET LOCAL ROLE c_guest;
  SELECT count(*) INTO v_cnt FROM context.item_versions WHERE item_id = v_priv_doc;
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: guest expected exactly 1 post-share item_version (v3), got %', v_cnt; END IF;
  SELECT count(*) INTO v_cnt FROM vault.secret_versions WHERE item_id = v_priv_doc AND version = 3;
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: guest did not see post-share secret v3'; END IF;

  -- ==========================================================================
  -- 5. Removing Circle Member: Owner Retains Access + Auto-Detach + Space Reassignment + Collision Guard
  -- ==========================================================================
  RESET ROLE;
  SET LOCAL ROLE c_carol;

  -- Seed a colliding external_key in c_carol's personal space first
  INSERT INTO context.items (space, title, body, external_key)
  VALUES ('c_carol', 'Carol Personal Colliding', 'Personal copy', 'shared-note')
  RETURNING id INTO v_carol_dup_doc;

  -- Carol creates a doc homed in c_family (sole owner = c_carol) with the same external_key 'shared-note'
  INSERT INTO context.items (space, title, body, external_key)
  VALUES ('c_family', 'Carol Family Note', 'Shared in family', 'shared-note')
  RETURNING id INTO v_carol_doc;

  -- Alice (owner of c_family) removes c_carol from c_family
  RESET ROLE;
  SET LOCAL ROLE c_alice;
  DELETE FROM context.circle_members WHERE circle = 'c_family' AND member = 'c_carol';

  -- c_carol's sole-owner link in c_family was auto-detached -> alice no longer sees v_carol_doc!
  SELECT count(*) INTO v_cnt FROM context.items WHERE id = v_carol_doc;
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: alice still saw carol sole-owner doc after removing carol from c_family'; END IF;

  -- Carol retains 100% ownership, space was reassigned to 'c_carol', and colliding external_key was disambiguated!
  RESET ROLE;
  SET LOCAL ROLE c_carol;
  SELECT space, external_key INTO v_space, v_ext FROM context.items WHERE id = v_carol_doc;
  IF v_space <> 'c_carol' THEN
    RAISE EXCEPTION 'FAIL: detached doc space was %, expected c_carol', v_space;
  END IF;
  IF v_ext NOT LIKE 'shared-note:detached:%' THEN
    RAISE EXCEPTION 'FAIL: colliding external_key was not disambiguated (got %)', v_ext;
  END IF;
  IF context.my_item_access(v_carol_doc) <> 3 THEN
    RAISE EXCEPTION 'FAIL: carol lost ownership of personal doc after removal from c_family';
  END IF;

  -- ==========================================================================
  -- 6. Cross-User Oracle Prevention
  -- ==========================================================================
  RESET ROLE;
  SET LOCAL ROLE c_guest;

  -- item_current_space returns NULL for unauthorized UUID (v_home_doc)
  IF context.item_current_space(v_home_doc) IS NOT NULL THEN
    RAISE EXCEPTION 'FAIL: item_current_space leaked unauthorized space to c_guest';
  END IF;

  -- my_circles hides c_home from c_guest
  SELECT count(*) INTO v_cnt FROM context.my_circles() WHERE circle = 'c_home';
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: my_circles leaked c_home to non-member c_guest'; END IF;

  -- Internal _item_access_for_role is NOT callable by app roles (42501)
  v_blocked := FALSE;
  BEGIN
    PERFORM context._item_access_for_role(v_home_doc, 'c_alice');
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := TRUE;
  END;
  IF NOT v_blocked THEN RAISE EXCEPTION 'FAIL: app role was allowed to call internal _item_access_for_role'; END IF;

  RAISE NOTICE 'PASS: 05_circles_and_item_acl.sql';
END $$;

ROLLBACK;

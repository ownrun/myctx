-- A key belongs to the person who set it and to the space the document was in at that time.
BEGIN;

INSERT INTO context.users (username) VALUES ('k_mom'), ('k_dad'), ('k_lee');

DO $$
DECLARE
  v_mom     uuid := context.resolve_user_id('k_mom');
  v_dad     uuid := context.resolve_user_id('k_dad');
  v_lee     uuid := context.resolve_user_id('k_lee');
  v_planted uuid;
  v_private uuid;
  v_plan    uuid;
  v_plan2   uuid;
  v_shared  uuid;
  v_found   record;
  v_way     text;
  v_space   text;
  v_state   text;
  v_detail  text;
BEGIN
  SET LOCAL ROLE myctx_user;
  PERFORM set_config('myctx.scopes', 'context:read,context:write,sharing:write', true);

  -- 1. Dad shares a keyed document with Mom, keeps read access and gets it into her space, by
  --    unlinking the circle himself or by waiting for Mom to leave it.
  FOREACH v_way IN ARRAY ARRAY['unlinked', 'left'] LOOP
    v_space := 'k_plant_' || v_way;
    PERFORM set_config('myctx.user_id', v_dad::text, true);
    INSERT INTO context.circles (name) VALUES (v_space);
    INSERT INTO context.circle_members (circle, user_id, role) VALUES (v_space, v_mom, 'write');
    INSERT INTO context.documents (space, title) VALUES (v_space, 'Planted') RETURNING id INTO v_planted;
    IF NOT context.set_document_key(v_planted, v_way) THEN RAISE EXCEPTION 'FAIL: a new key reported no change'; END IF;
    IF context.set_document_key(v_planted, v_way) THEN RAISE EXCEPTION 'FAIL: the same key reported a change'; END IF;
    INSERT INTO context.document_members (document_id, user_id, role) VALUES (v_planted, v_mom, 'owner');
    UPDATE context.document_members SET role = 'read' WHERE document_id = v_planted AND user_id = v_dad;
    IF v_way = 'unlinked' THEN
      DELETE FROM context.document_circles WHERE document_id = v_planted AND circle = v_space;
    ELSE
      PERFORM set_config('myctx.user_id', v_mom::text, true);
      DELETE FROM context.circle_members WHERE circle = v_space AND user_id = v_mom;
    END IF;

    PERFORM set_config('myctx.user_id', v_mom::text, true);
    IF NOT EXISTS (SELECT FROM context.documents WHERE id = v_planted AND space = 'k_mom') THEN
      RAISE EXCEPTION 'FAIL: the document did not move, so the check below proves nothing';
    END IF;
    IF EXISTS (SELECT FROM context.find_document_by_key('k_mom', v_way)) THEN
      RAISE EXCEPTION 'FAIL: dad''s key % decides where mom''s save goes', v_way;
    END IF;
    IF context.document_key(v_planted, 'k_mom', NULL) IS NOT NULL
       OR EXISTS (SELECT FROM context.document_keys) THEN
      RAISE EXCEPTION 'FAIL: mom can see dad''s key';
    END IF;
  END LOOP;

  -- 2. A writer can key mom's document for himself. It changes nothing for mom.
  INSERT INTO context.documents (space, title) VALUES ('k_mom', 'Shared for edits') RETURNING id INTO v_private;
  INSERT INTO context.document_members (document_id, user_id, role) VALUES (v_private, v_dad, 'write'), (v_private, v_lee, 'read');
  PERFORM set_config('myctx.user_id', v_dad::text, true);
  PERFORM context.set_document_key(v_private, 'diary');
  SELECT * INTO v_found FROM context.find_document_by_key('k_mom', 'diary');
  IF v_found.document_id IS DISTINCT FROM v_private OR NOT v_found.usable THEN
    RAISE EXCEPTION 'FAIL: a writer cannot use his own key';
  END IF;
  PERFORM set_config('myctx.user_id', v_mom::text, true);
  IF EXISTS (SELECT FROM context.find_document_by_key('k_mom', 'diary')) THEN
    RAISE EXCEPTION 'FAIL: a writer chose a key in another personal space';
  END IF;

  -- 3. The database refuses every other way to set a key.
  PERFORM set_config('myctx.user_id', v_lee::text, true);
  FOREACH v_way IN ARRAY ARRAY[
    format('SELECT context.set_document_key(%L, ''reader'')', v_private),
    format('INSERT INTO context.document_keys (document_id, user_id, space, key) VALUES (%L, %L, ''k_mom'', ''x'')', v_private, v_mom),
    'UPDATE context.document_keys SET key = ''x''',
    'DELETE FROM context.document_keys'
  ] LOOP
    v_state := NULL;
    BEGIN EXECUTE v_way; EXCEPTION WHEN OTHERS THEN v_state := SQLSTATE; END;
    IF v_state IS DISTINCT FROM '42501' THEN RAISE EXCEPTION 'FAIL: expected 42501, got % for: %', v_state, v_way; END IF;
  END LOOP;
  PERFORM set_config('myctx.user_id', v_mom::text, true);
  v_state := NULL;
  BEGIN
    INSERT INTO context.documents (space, title, external_key) VALUES ('k_mom', 'Old style', 'taxes');
  EXCEPTION WHEN check_violation THEN v_state := SQLSTATE; END;
  IF v_state IS NULL THEN RAISE EXCEPTION 'FAIL: a person''s key was stored on the document'; END IF;

  -- 4. A key stops matching when its document leaves the space, and stays with the newer document.
  INSERT INTO context.circles (name) VALUES ('k_family');
  INSERT INTO context.circle_members (circle, user_id, role) VALUES ('k_family', v_dad, 'write');
  INSERT INTO context.documents (space, title) VALUES ('k_mom', 'Plan') RETURNING id INTO v_plan;
  PERFORM context.set_document_key(v_plan, 'plan');
  UPDATE context.documents SET space = 'k_family' WHERE id = v_plan;
  IF EXISTS (SELECT FROM context.find_document_by_key('k_mom', 'plan'))
     OR EXISTS (SELECT FROM context.find_document_by_key('k_family', 'plan')) THEN
    RAISE EXCEPTION 'FAIL: the key followed a document out of its space';
  END IF;
  INSERT INTO context.documents (space, title) VALUES ('k_mom', 'Plan 2') RETURNING id INTO v_plan2;
  PERFORM context.set_document_key(v_plan2, 'plan');
  DELETE FROM context.document_circles WHERE document_id = v_plan AND circle = 'k_family';
  IF NOT EXISTS (SELECT FROM context.documents WHERE id = v_plan AND space = 'k_mom')
     OR (SELECT document_id FROM context.find_document_by_key('k_mom', 'plan')) IS DISTINCT FROM v_plan2 THEN
    RAISE EXCEPTION 'FAIL: a returning document took its old key back';
  END IF;

  -- The same without a save in between: dad sends mom's document back and stays an owner.
  INSERT INTO context.documents (space, title) VALUES ('k_mom', 'Journal') RETURNING id INTO v_shared;
  PERFORM context.set_document_key(v_shared, 'returned');
  INSERT INTO context.document_members (document_id, user_id, role) VALUES (v_shared, v_dad, 'owner');
  UPDATE context.documents SET space = 'k_family' WHERE id = v_shared;
  PERFORM set_config('myctx.user_id', v_dad::text, true);
  DELETE FROM context.document_circles WHERE document_id = v_shared AND circle = 'k_family';
  PERFORM set_config('myctx.user_id', v_mom::text, true);
  IF NOT EXISTS (SELECT FROM context.documents WHERE id = v_shared AND space = 'k_mom') THEN
    RAISE EXCEPTION 'FAIL: the document did not return, so the check below proves nothing';
  END IF;
  IF EXISTS (SELECT FROM context.find_document_by_key('k_mom', 'returned')) THEN
    RAISE EXCEPTION 'FAIL: dad revived mom''s key on a document he can read';
  END IF;

  -- 5. A key in use is not taken from an active document. An archived one gives it up.
  BEGIN
    PERFORM context.set_document_key(v_plan, 'plan');
    RAISE EXCEPTION 'FAIL: one key names two active documents';
  EXCEPTION WHEN unique_violation THEN
    GET STACKED DIAGNOSTICS v_detail = PG_EXCEPTION_DETAIL;
    IF v_detail <> 'document_key_in_use' THEN RAISE EXCEPTION 'FAIL: unexpected detail %', v_detail; END IF;
  END;
  UPDATE context.documents SET archived_at = now() WHERE id = v_plan2;
  IF EXISTS (SELECT FROM context.find_document_by_key('k_mom', 'plan')) THEN
    RAISE EXCEPTION 'FAIL: a key named an archived document';
  END IF;
  PERFORM context.set_document_key(v_plan, 'plan');
  UPDATE context.documents SET archived_at = NULL WHERE id = v_plan2;
  IF (SELECT document_id FROM context.find_document_by_key('k_mom', 'plan')) IS DISTINCT FROM v_plan
     OR (SELECT count(*) FROM context.document_keys WHERE key = 'plan') <> 2 THEN
    RAISE EXCEPTION 'FAIL: a restored document took its old key back, or lost its relation';
  END IF;

  -- 6. In a circle, another member's key is reported, never used. Someone who cannot read that
  --    document learns nothing.
  PERFORM set_config('myctx.user_id', v_dad::text, true);
  INSERT INTO context.documents (space, title) VALUES ('k_family', 'Dossier') RETURNING id INTO v_shared;
  PERFORM context.set_document_key(v_shared, 'dossier');
  PERFORM set_config('myctx.user_id', v_mom::text, true);
  SELECT * INTO v_found FROM context.find_document_by_key('k_family', 'dossier');
  IF v_found.document_id IS DISTINCT FROM v_shared OR v_found.usable THEN
    RAISE EXCEPTION 'FAIL: expected dad''s document as not usable, got %', v_found;
  END IF;
  PERFORM set_config('myctx.user_id', v_lee::text, true);
  IF EXISTS (SELECT FROM context.find_document_by_key('k_family', 'dossier')) THEN
    RAISE EXCEPTION 'FAIL: a key in a circle leaked to a stranger';
  END IF;
  -- Mom takes the key for herself, and each of them keeps their own.
  PERFORM set_config('myctx.user_id', v_mom::text, true);
  PERFORM context.set_document_key(v_shared, 'dossier');
  SELECT * INTO v_found FROM context.find_document_by_key('k_family', 'dossier');
  IF v_found.document_id IS DISTINCT FROM v_shared OR NOT v_found.usable THEN
    RAISE EXCEPTION 'FAIL: mom cannot use her own key in the circle';
  END IF;
  IF NOT context.set_document_key(v_shared, NULL) OR context.set_document_key(v_shared, NULL) THEN
    RAISE EXCEPTION 'FAIL: clearing a key reported the wrong change';
  END IF;
  PERFORM set_config('myctx.user_id', v_dad::text, true);
  IF context.document_key(v_shared, 'k_family', NULL) IS DISTINCT FROM 'dossier' THEN
    RAISE EXCEPTION 'FAIL: mom cleared dad''s key';
  END IF;
  -- Someone outside the circle can use a key for himself, but it blocks no member's save.
  INSERT INTO context.document_members (document_id, user_id, role) VALUES (v_shared, v_lee, 'write');
  PERFORM set_config('myctx.user_id', v_lee::text, true);
  PERFORM context.set_document_key(v_shared, 'outsider');
  IF NOT (SELECT usable FROM context.find_document_by_key('k_family', 'outsider')) THEN
    RAISE EXCEPTION 'FAIL: a writer outside the circle cannot use his own key';
  END IF;
  PERFORM set_config('myctx.user_id', v_dad::text, true);
  IF EXISTS (SELECT FROM context.find_document_by_key('k_family', 'outsider')) THEN
    RAISE EXCEPTION 'FAIL: someone outside the circle blocks a member''s key';
  END IF;
  DELETE FROM context.document_members WHERE document_id = v_shared AND user_id = v_lee;

  -- 7. An agent limited to some documents cannot see the other keys or take one of them.
  RESET ROLE;
  INSERT INTO vault.agents (user_id, agent_id, default_name, selected_only) VALUES (v_mom, 'k-agent', 'Agent', true);
  INSERT INTO vault.agent_documents (user_id, agent_id, document_id) VALUES (v_mom, 'k-agent', v_private);
  SET LOCAL ROLE myctx_user;
  PERFORM set_config('myctx.user_id', v_mom::text, true);
  PERFORM set_config('myctx.agent_id', 'k-agent', true);
  IF EXISTS (SELECT FROM context.document_keys)
     OR EXISTS (SELECT FROM context.find_document_by_key('k_mom', 'plan')) THEN
    RAISE EXCEPTION 'FAIL: a limited agent sees keys of other documents';
  END IF;
  BEGIN
    PERFORM context.set_document_key(v_private, 'plan');
    RAISE EXCEPTION 'FAIL: a limited agent took a key from a document it cannot see';
  EXCEPTION WHEN unique_violation THEN NULL;
  END;
  PERFORM set_config('myctx.agent_id', '', true);

  -- 8. Scopes apply.
  PERFORM set_config('myctx.scopes', 'context:read', true);
  v_state := NULL;
  BEGIN PERFORM context.set_document_key(v_private, 'x'); EXCEPTION WHEN insufficient_privilege THEN v_state := SQLSTATE; END;
  IF v_state IS NULL THEN RAISE EXCEPTION 'FAIL: a read-only token set a key'; END IF;
  PERFORM set_config('myctx.scopes', 'vault:read', true);
  IF EXISTS (SELECT FROM context.document_keys)
     OR EXISTS (SELECT FROM context.find_document_by_key('k_mom', 'plan')) THEN
    RAISE EXCEPTION 'FAIL: keys are readable without context:read';
  END IF;
  PERFORM set_config('myctx.scopes', 'context:read,context:write,sharing:write', true);

  -- 9. Keys survive a change of username, for everyone who has a key in that space.
  RESET ROLE;
  UPDATE context.users SET username = 'k_mum' WHERE id = v_mom;
  SET LOCAL ROLE myctx_user;
  IF (SELECT document_id FROM context.find_document_by_key('k_mum', 'plan')) IS DISTINCT FROM v_plan THEN
    RAISE EXCEPTION 'FAIL: mom lost her key in the rename';
  END IF;
  PERFORM set_config('myctx.user_id', v_dad::text, true);
  IF (SELECT document_id FROM context.find_document_by_key('k_mum', 'diary')) IS DISTINCT FROM v_private THEN
    RAISE EXCEPTION 'FAIL: dad lost his key in the rename';
  END IF;

  RAISE NOTICE 'PASS: 36_document_keys.sql';
END $$;

ROLLBACK;

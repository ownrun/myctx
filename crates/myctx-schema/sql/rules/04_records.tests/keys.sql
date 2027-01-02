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
  SET LOCAL ROLE myctx_request;
  PERFORM set_config('myctx.scopes', 'context:read,context:write,sharing:write', true);

  -- 1. Dad shares a keyed document with Mom, keeps read access and gets it into her space, by
  --    unlinking the circle himself or by waiting for Mom to leave it.
  FOREACH v_way IN ARRAY ARRAY['unlinked', 'left'] LOOP
    v_space := 'k_plant_' || v_way;
    PERFORM set_config('myctx.user_id', v_dad::text, true);
    INSERT INTO context.circles (name) VALUES (v_space);
    INSERT INTO context.circle_members (circle, user_id, role) VALUES (v_space, v_mom, 'write');
    v_planted := context.add_record('document', v_space, 'Planted');
    IF NOT context.set_record_key(v_planted, v_way) THEN RAISE EXCEPTION 'FAIL: a new key reported no change'; END IF;
    IF context.set_record_key(v_planted, v_way) THEN RAISE EXCEPTION 'FAIL: the same key reported a change'; END IF;
    INSERT INTO context.record_members (record_id, user_id, role) VALUES (v_planted, v_mom, 'owner');
    UPDATE context.record_members SET role = 'read' WHERE record_id = v_planted AND user_id = v_dad;
    IF v_way = 'unlinked' THEN
      DELETE FROM context.record_circles WHERE record_id = v_planted AND circle = v_space;
    ELSE
      PERFORM set_config('myctx.user_id', v_mom::text, true);
      DELETE FROM context.circle_members WHERE circle = v_space AND user_id = v_mom;
    END IF;

    PERFORM set_config('myctx.user_id', v_mom::text, true);
    IF NOT EXISTS (SELECT FROM context.records WHERE id = v_planted AND space = 'k_mom') THEN
      RAISE EXCEPTION 'FAIL: the document did not move, so the check below proves nothing';
    END IF;
    IF EXISTS (SELECT FROM context.find_record_by_key('k_mom', v_way)) THEN
      RAISE EXCEPTION 'FAIL: dad''s key % decides where mom''s save goes', v_way;
    END IF;
    IF context.record_key(v_planted, 'k_mom', NULL) IS NOT NULL
       OR EXISTS (SELECT FROM context.record_keys) THEN
      RAISE EXCEPTION 'FAIL: mom can see dad''s key';
    END IF;
  END LOOP;

  -- 2. A writer can key mom's document for himself. It changes nothing for mom.
  v_private := context.add_record('document', 'k_mom', 'Shared for edits');
  INSERT INTO context.record_members (record_id, user_id, role) VALUES (v_private, v_dad, 'write'), (v_private, v_lee, 'read');
  PERFORM set_config('myctx.user_id', v_dad::text, true);
  PERFORM context.set_record_key(v_private, 'diary');
  SELECT * INTO v_found FROM context.find_record_by_key('k_mom', 'diary');
  IF v_found.record_id IS DISTINCT FROM v_private OR NOT v_found.usable THEN
    RAISE EXCEPTION 'FAIL: a writer cannot use his own key';
  END IF;
  PERFORM set_config('myctx.user_id', v_mom::text, true);
  IF EXISTS (SELECT FROM context.find_record_by_key('k_mom', 'diary')) THEN
    RAISE EXCEPTION 'FAIL: a writer chose a key in another personal space';
  END IF;

  -- 3. The database refuses every other way to set a key.
  PERFORM set_config('myctx.user_id', v_lee::text, true);
  FOREACH v_way IN ARRAY ARRAY[
    format('SELECT context.set_record_key(%L, ''reader'')', v_private),
    format('INSERT INTO context.record_keys (record_id, user_id, space, key) VALUES (%L, %L, ''k_mom'', ''x'')', v_private, v_mom),
    'UPDATE context.record_keys SET key = ''x''',
    'DELETE FROM context.record_keys'
  ] LOOP
    v_state := NULL;
    BEGIN EXECUTE v_way; EXCEPTION WHEN OTHERS THEN v_state := SQLSTATE; END;
    IF v_state IS DISTINCT FROM '42501' THEN RAISE EXCEPTION 'FAIL: expected 42501, got % for: %', v_state, v_way; END IF;
  END LOOP;
  PERFORM set_config('myctx.user_id', v_mom::text, true);
  v_state := NULL;
  BEGIN
    PERFORM context.add_record('document', 'k_mom', 'Old style', p_key => 'taxes');
  EXCEPTION WHEN check_violation THEN v_state := SQLSTATE; END;
  IF v_state IS NULL THEN RAISE EXCEPTION 'FAIL: a person''s key was stored on the document'; END IF;

  -- 4. A key stays taken when its document leaves the space, but no save uses it.
  INSERT INTO context.circles (name) VALUES ('k_family');
  INSERT INTO context.circle_members (circle, user_id, role) VALUES ('k_family', v_dad, 'write');
  v_plan := context.add_record('document', 'k_mom', 'Plan');
  v_plan2 := context.add_record('document', 'k_mom', 'Plan 2');
  PERFORM context.set_record_key(v_plan, 'plan');
  UPDATE context.records SET space = 'k_family' WHERE id = v_plan;
  IF (SELECT f FROM context.find_record_by_key('k_mom', 'plan') f) IS DISTINCT FROM (v_plan, false)
     OR EXISTS (SELECT FROM context.find_record_by_key('k_family', 'plan')) THEN
    RAISE EXCEPTION 'FAIL: the key followed a document out of its space, or became free';
  END IF;
  BEGIN
    PERFORM context.set_record_key(v_plan2, 'plan');
    RAISE EXCEPTION 'FAIL: the key of a document that was moved is free';
  EXCEPTION WHEN unique_violation THEN NULL;
  END;
  DELETE FROM context.record_circles WHERE record_id = v_plan AND circle = 'k_family';
  IF NOT EXISTS (SELECT FROM context.records WHERE id = v_plan AND space = 'k_mom')
     OR (SELECT f FROM context.find_record_by_key('k_mom', 'plan') f) IS DISTINCT FROM (v_plan, false) THEN
    RAISE EXCEPTION 'FAIL: a save goes to a document that came back';
  END IF;
  PERFORM context.set_record_key(v_plan, 'plan');
  IF NOT (SELECT usable FROM context.find_record_by_key('k_mom', 'plan')) THEN
    RAISE EXCEPTION 'FAIL: mom cannot use her key again';
  END IF;

  -- The same when dad sends mom's document back and stays an owner.
  v_shared := context.add_record('document', 'k_mom', 'Journal');
  PERFORM context.set_record_key(v_shared, 'returned');
  INSERT INTO context.record_members (record_id, user_id, role) VALUES (v_shared, v_dad, 'owner');
  UPDATE context.records SET space = 'k_family' WHERE id = v_shared;
  PERFORM set_config('myctx.user_id', v_dad::text, true);
  DELETE FROM context.record_circles WHERE record_id = v_shared AND circle = 'k_family';
  PERFORM set_config('myctx.user_id', v_mom::text, true);
  IF NOT EXISTS (SELECT FROM context.records WHERE id = v_shared AND space = 'k_mom') THEN
    RAISE EXCEPTION 'FAIL: the document did not return, so the check below proves nothing';
  END IF;
  IF (SELECT usable FROM context.find_record_by_key('k_mom', 'returned')) THEN
    RAISE EXCEPTION 'FAIL: dad revived mom''s key on a document he can read';
  END IF;

  -- 5. A key in use is not taken from another document, also not from an archived one. A deleted one gives it up.
  BEGIN
    PERFORM context.set_record_key(v_plan2, 'plan');
    RAISE EXCEPTION 'FAIL: one key names two active documents';
  EXCEPTION WHEN unique_violation THEN
    GET STACKED DIAGNOSTICS v_detail = PG_EXCEPTION_DETAIL;
    IF v_detail <> 'document_key_in_use' THEN RAISE EXCEPTION 'FAIL: unexpected detail %', v_detail; END IF;
  END;
  UPDATE context.records SET archived_at = now() WHERE id = v_plan;
  IF (SELECT f FROM context.find_record_by_key('k_mom', 'plan') f) IS DISTINCT FROM (v_plan, false) THEN
    RAISE EXCEPTION 'FAIL: the key of an archived document is free, or a save changes it';
  END IF;
  BEGIN
    PERFORM context.set_record_key(v_plan2, 'plan');
    RAISE EXCEPTION 'FAIL: an archived document lost its key';
  EXCEPTION WHEN unique_violation THEN NULL;
  END;
  UPDATE context.records SET archived_at = NULL WHERE id = v_plan;
  IF NOT (SELECT usable FROM context.find_record_by_key('k_mom', 'plan')) THEN
    RAISE EXCEPTION 'FAIL: a restored document lost its key';
  END IF;
  PERFORM set_config('myctx.scopes', 'console:full', true);
  PERFORM context.move_to_trash(v_plan, (SELECT revision FROM context.records WHERE id = v_plan), 30);
  IF EXISTS (SELECT FROM context.find_record_by_key('k_mom', 'plan')) THEN
    RAISE EXCEPTION 'FAIL: a key names a deleted document';
  END IF;
  PERFORM context.restore_from_trash(v_plan);
  IF NOT (SELECT usable FROM context.find_record_by_key('k_mom', 'plan')) THEN
    RAISE EXCEPTION 'FAIL: nobody took the key, but the restored document came back without it';
  END IF;
  PERFORM context.move_to_trash(v_plan, (SELECT revision FROM context.records WHERE id = v_plan), 30);
  PERFORM context.set_record_key(v_plan2, 'plan');
  PERFORM context.restore_from_trash(v_plan);
  PERFORM set_config('myctx.scopes', 'context:read,context:write,sharing:write', true);
  IF (SELECT f FROM context.find_record_by_key('k_mom', 'plan') f) IS DISTINCT FROM (v_plan2, true)
     OR context.record_key(v_plan, 'k_mom', NULL) IS NOT NULL THEN
    RAISE EXCEPTION 'FAIL: a restored document took its old key back';
  END IF;

  -- 6. In a circle, another member's key is reported, never used. Someone who cannot read that
  --    document learns nothing.
  PERFORM set_config('myctx.user_id', v_dad::text, true);
  v_shared := context.add_record('document', 'k_family', 'Dossier');
  PERFORM context.set_record_key(v_shared, 'dossier');
  PERFORM set_config('myctx.user_id', v_mom::text, true);
  SELECT * INTO v_found FROM context.find_record_by_key('k_family', 'dossier');
  IF v_found.record_id IS DISTINCT FROM v_shared OR v_found.usable THEN
    RAISE EXCEPTION 'FAIL: expected dad''s document as not usable, got %', v_found;
  END IF;
  PERFORM set_config('myctx.user_id', v_lee::text, true);
  IF EXISTS (SELECT FROM context.find_record_by_key('k_family', 'dossier')) THEN
    RAISE EXCEPTION 'FAIL: a key in a circle leaked to a stranger';
  END IF;
  -- It stays taken for mom while dad's document is archived, and after he moved it, as long as she can find it.
  PERFORM set_config('myctx.user_id', v_dad::text, true);
  v_planted := context.add_record('document', 'k_family', 'Budget');
  PERFORM context.set_record_key(v_planted, 'budget');
  INSERT INTO context.record_members (record_id, user_id, role) VALUES (v_planted, v_mom, 'write');
  FOREACH v_way IN ARRAY ARRAY['archived_at = now()', 'archived_at = NULL', 'space = ''k_dad'''] LOOP
    PERFORM set_config('myctx.user_id', v_dad::text, true);
    EXECUTE format('UPDATE context.records SET %s WHERE id = %L', v_way, v_planted);
    PERFORM set_config('myctx.user_id', v_mom::text, true);
    IF (SELECT f FROM context.find_record_by_key('k_family', 'budget') f) IS DISTINCT FROM (v_planted, false) THEN
      RAISE EXCEPTION 'FAIL: dad''s key is free after: %', v_way;
    END IF;
  END LOOP;
  PERFORM set_config('myctx.user_id', v_dad::text, true);
  DELETE FROM context.record_members WHERE record_id = v_planted AND user_id = v_mom;
  DELETE FROM context.record_circles WHERE record_id = v_planted;
  PERFORM set_config('myctx.user_id', v_mom::text, true);
  IF EXISTS (SELECT FROM context.find_record_by_key('k_family', 'budget')) THEN
    RAISE EXCEPTION 'FAIL: a key tells about a document that mom cannot find';
  END IF;
  -- Mom takes the key for herself, and each of them keeps their own.
  PERFORM context.set_record_key(v_shared, 'dossier');
  SELECT * INTO v_found FROM context.find_record_by_key('k_family', 'dossier');
  IF v_found.record_id IS DISTINCT FROM v_shared OR NOT v_found.usable THEN
    RAISE EXCEPTION 'FAIL: mom cannot use her own key in the circle';
  END IF;
  IF NOT context.set_record_key(v_shared, NULL) OR context.set_record_key(v_shared, NULL) THEN
    RAISE EXCEPTION 'FAIL: clearing a key reported the wrong change';
  END IF;
  PERFORM set_config('myctx.user_id', v_dad::text, true);
  IF context.record_key(v_shared, 'k_family', NULL) IS DISTINCT FROM 'dossier' THEN
    RAISE EXCEPTION 'FAIL: mom cleared dad''s key';
  END IF;
  -- Someone outside the circle can use a key for himself, but it blocks no member's save.
  INSERT INTO context.record_members (record_id, user_id, role) VALUES (v_shared, v_lee, 'write');
  PERFORM set_config('myctx.user_id', v_lee::text, true);
  IF EXISTS (SELECT FROM context.find_record_by_key('k_family', 'dossier')) THEN
    RAISE EXCEPTION 'FAIL: a member''s key leaked to a reader outside the circle';
  END IF;
  PERFORM context.set_record_key(v_shared, 'outsider');
  IF NOT (SELECT usable FROM context.find_record_by_key('k_family', 'outsider')) THEN
    RAISE EXCEPTION 'FAIL: a writer outside the circle cannot use his own key';
  END IF;
  PERFORM set_config('myctx.user_id', v_dad::text, true);
  IF EXISTS (SELECT FROM context.find_record_by_key('k_family', 'outsider')) THEN
    RAISE EXCEPTION 'FAIL: someone outside the circle blocks a member''s key';
  END IF;
  DELETE FROM context.record_members WHERE record_id = v_shared AND user_id = v_lee;
  -- Lee cannot find that document any more, so his key is free.
  PERFORM set_config('myctx.user_id', v_lee::text, true);
  IF EXISTS (SELECT FROM context.find_record_by_key('k_family', 'outsider')) THEN
    RAISE EXCEPTION 'FAIL: a key tells about a document that lee cannot find';
  END IF;
  PERFORM set_config('myctx.user_id', v_mom::text, true);

  -- 7. An agent limited to some documents cannot see the other keys or take one of them.
  RESET ROLE;
  INSERT INTO context.agents (user_id, agent_id, default_name, selected_only) VALUES (v_mom, repeat('a', 64), 'Agent', true);
  INSERT INTO context.agent_records (user_id, agent_id, record_id) VALUES (v_mom, repeat('a', 64), v_private);
  SET LOCAL ROLE myctx_request;
  PERFORM set_config('myctx.user_id', v_mom::text, true);
  PERFORM set_config('myctx.agent_id', repeat('a', 64), true);
  IF EXISTS (SELECT FROM context.record_keys)
     OR EXISTS (SELECT FROM context.find_record_by_key('k_mom', 'plan')) THEN
    RAISE EXCEPTION 'FAIL: a limited agent sees keys of other documents';
  END IF;
  BEGIN
    PERFORM context.set_record_key(v_private, 'plan');
    RAISE EXCEPTION 'FAIL: a limited agent took a key from a document it cannot see';
  EXCEPTION WHEN unique_violation THEN NULL;
  END;
  PERFORM set_config('myctx.agent_id', '', true);

  -- 8. Scopes apply.
  PERFORM set_config('myctx.scopes', 'context:read', true);
  v_state := NULL;
  BEGIN PERFORM context.set_record_key(v_private, 'x'); EXCEPTION WHEN insufficient_privilege THEN v_state := SQLSTATE; END;
  IF v_state IS NULL THEN RAISE EXCEPTION 'FAIL: a read-only token set a key'; END IF;
  PERFORM set_config('myctx.scopes', 'vault:read', true);
  IF EXISTS (SELECT FROM context.record_keys)
     OR EXISTS (SELECT FROM context.find_record_by_key('k_mom', 'plan')) THEN
    RAISE EXCEPTION 'FAIL: keys are readable without context:read';
  END IF;
  PERFORM set_config('myctx.scopes', 'context:read,context:write,sharing:write', true);

  -- 9. Keys survive a change of username, for everyone who has a key in that space.
  RESET ROLE;
  UPDATE context.users SET username = 'k_mum' WHERE id = v_mom;
  SET LOCAL ROLE myctx_request;
  IF (SELECT record_id FROM context.find_record_by_key('k_mum', 'plan')) IS DISTINCT FROM v_plan2 THEN
    RAISE EXCEPTION 'FAIL: mom lost her key in the rename';
  END IF;
  PERFORM set_config('myctx.user_id', v_dad::text, true);
  IF (SELECT record_id FROM context.find_record_by_key('k_mum', 'diary')) IS DISTINCT FROM v_private THEN
    RAISE EXCEPTION 'FAIL: dad lost his key in the rename';
  END IF;

END $$;

ROLLBACK;

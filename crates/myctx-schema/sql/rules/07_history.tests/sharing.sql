-- Every sharing change leaves one entry in the audit log. A new kind of change needs a row here.
BEGIN;
INSERT INTO context.users (username) VALUES ('au_owner'), ('au_reader'), ('au_new');

DO $$
DECLARE
  ids constant jsonb := (SELECT jsonb_object_agg(username, id) FROM context.users WHERE username LIKE 'au\_%');
  doc uuid;
  last_entry bigint;
  change record;
  entries text;
  problems text := '';
BEGIN
  PERFORM set_config('myctx.scopes', 'console:full', true);
  PERFORM set_config('myctx.user_id', ids->>'au_owner', true);
  SET LOCAL ROLE myctx_request;
  INSERT INTO context.circles (name) VALUES ('au_circle'), ('au_other');
  INSERT INTO context.circle_members (circle, user_id, role) VALUES ('au_circle', (ids->>'au_reader')::uuid, 'read');
  doc := context.add_record('document', 'au_owner', 'Shared');
  INSERT INTO context.record_members (record_id, user_id, role) VALUES (doc, (ids->>'au_reader')::uuid, 'read');
  INSERT INTO context.record_circles (record_id, circle, access) VALUES (doc, 'au_circle', 'read');
  RESET ROLE;
  SELECT max(id) INTO last_entry FROM context.audit_log;

  FOR change IN SELECT * FROM (VALUES
    ('create a circle', 'INSERT context.circles au_new_circle',
      $q$INSERT INTO context.circles (name) VALUES ('au_new_circle')$q$),
    ('archive a circle', 'UPDATE context.circles au_circle',
      $q$UPDATE context.circles SET archived_at = now() WHERE name = 'au_circle'$q$),
    ('invite to a circle', 'INSERT context.circle_members au_circle',
      $q$INSERT INTO context.circle_members (circle, user_id, role) VALUES ('au_circle', ($2->>'au_new')::uuid, 'read')$q$),
    ('change a role in a circle', 'UPDATE context.circle_members au_circle',
      $q$UPDATE context.circle_members SET role = 'write' WHERE circle = 'au_circle' AND user_id = ($2->>'au_reader')::uuid$q$),
    ('remove from a circle', 'DELETE context.circle_members au_circle',
      $q$DELETE FROM context.circle_members WHERE circle = 'au_circle' AND user_id = ($2->>'au_reader')::uuid$q$),
    ('share a document', 'INSERT context.record_members au_owner',
      $q$INSERT INTO context.record_members (record_id, user_id, role) VALUES ($1, ($2->>'au_new')::uuid, 'read')$q$),
    ('change a role on a document', 'UPDATE context.record_members au_owner',
      $q$UPDATE context.record_members SET role = 'write' WHERE record_id = $1 AND user_id = ($2->>'au_reader')::uuid$q$),
    ('remove from a document', 'DELETE context.record_members au_owner',
      $q$DELETE FROM context.record_members WHERE record_id = $1 AND user_id = ($2->>'au_reader')::uuid$q$),
    ('link a document', 'INSERT context.record_circles au_other',
      $q$INSERT INTO context.record_circles (record_id, circle, access) VALUES ($1, 'au_other', 'read')$q$),
    ('change a link', 'UPDATE context.record_circles au_circle',
      $q$UPDATE context.record_circles SET access = 'write' WHERE record_id = $1 AND circle = 'au_circle'$q$),
    ('unlink a document', 'DELETE context.record_circles au_circle',
      $q$DELETE FROM context.record_circles WHERE record_id = $1 AND circle = 'au_circle'$q$)
  ) t(name, expected, query) LOOP
    BEGIN
      SET LOCAL ROLE myctx_request;
      EXECUTE change.query USING doc, ids;
      RESET ROLE;
      SELECT string_agg(concat_ws(' ', action, table_name, space), ', ' ORDER BY id) INTO entries
        FROM context.audit_log WHERE id > last_entry AND changed_by = context.resolve_user_id('au_owner');
      -- Undo it, so that every change starts from the same state.
      RAISE EXCEPTION USING ERRCODE = 'UNDO0';
    EXCEPTION WHEN SQLSTATE 'UNDO0' THEN NULL;
    END;
    IF entries IS DISTINCT FROM change.expected THEN
      problems := problems || format(E'\n%s: %s, expected %s', change.name, coalesce(entries, 'nothing'), change.expected);
    END IF;
  END LOOP;
  IF problems <> '' THEN RAISE EXCEPTION 'FAIL: audit entries:%', problems; END IF;

  -- The log gives a reason of its own only when the last owner leaves a circle, not when a record moves away.
  SET LOCAL ROLE myctx_request;
  UPDATE context.records SET space = 'au_other' WHERE id = doc;
  UPDATE context.records SET space = 'au_owner' WHERE id = doc;
  DELETE FROM context.record_circles WHERE record_id = doc;
  INSERT INTO context.circle_members (circle, user_id, role) VALUES ('au_circle', (ids->>'au_new')::uuid, 'owner');
  INSERT INTO context.record_circles (record_id, circle, access) VALUES (doc, 'au_circle', 'read');
  RESET ROLE;
  SELECT max(id) INTO last_entry FROM context.audit_log;
  IF EXISTS (SELECT FROM context.audit_log WHERE change_reason IS NOT NULL) THEN RAISE EXCEPTION 'FAIL: an invented reason'; END IF;
  SET LOCAL ROLE myctx_request;
  DELETE FROM context.circle_members WHERE circle = 'au_circle' AND user_id = (ids->>'au_owner')::uuid;
  RESET ROLE;
  IF (SELECT array_agg(change_reason::text) FROM context.audit_log WHERE id > last_entry AND table_name = 'context.record_circles')
    IS DISTINCT FROM ARRAY['Auto-detached after sole owner left circle'] THEN
    RAISE EXCEPTION 'FAIL: no reason when the last owner left';
  END IF;
END $$;
ROLLBACK;

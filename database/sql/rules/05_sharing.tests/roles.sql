-- Every role tries the sharing actions in docs/permissions.md. A new rule there needs a row here.
-- A file follows the same rules as a document.
BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/blob.sql
INSERT INTO context.users (username) VALUES
  ('m_owner'), ('m_partner'), ('m_writer'), ('m_reader'), ('m_stranger'), ('m_guest'), ('m_new');

DO $$
DECLARE
  people constant text[] := '{m_owner,m_partner,m_writer,m_reader,m_stranger}';
  ids constant jsonb := (SELECT jsonb_object_agg(username, id) FROM context.users WHERE username LIKE 'm\_%');
  shared uuid;
  rule record;
  person text;
  changed integer[];
  n integer;
  problems text := '';
  aid text;
  sha text := pg_temp.blob('x');
  kind text;
BEGIN
  FOREACH kind IN ARRAY '{document,file}'::text[] LOOP
  BEGIN
  PERFORM set_config('myctx.scopes', 'console:full', true);
  SET LOCAL ROLE myctx_user;
  FOREACH person IN ARRAY people LOOP
    PERFORM set_config('myctx.user_id', ids->>person, true);
    PERFORM context.add_record(kind, person, 'Own',
      p_mime => CASE kind WHEN 'file' THEN 'text/plain' END, p_checksum => CASE kind WHEN 'file' THEN sha END);
  END LOOP;

  -- The partner is a second owner. Everyone but the stranger has the same role on the record
  -- "Shared", in m_circle and in m_joint, which has joint ownership.
  PERFORM set_config('myctx.user_id', ids->>'m_owner', true);
  INSERT INTO context.circles (name, auto_co_own) VALUES ('m_circle', false), ('m_joint', true);
  shared := context.add_record(kind, 'm_owner', 'Shared',
    p_mime => CASE kind WHEN 'file' THEN 'text/plain' END, p_checksum => CASE kind WHEN 'file' THEN sha END);
  PERFORM context.add_record(kind, 'm_owner', 'Old',
    p_mime => CASE kind WHEN 'file' THEN 'text/plain' END, p_checksum => CASE kind WHEN 'file' THEN sha END);
  UPDATE context.records SET archived_at = now() WHERE title = 'Old';
  FOR rule IN SELECT * FROM (VALUES ('m_partner','owner'), ('m_writer','write'), ('m_reader','read'), ('m_guest','read')) r(name, role) LOOP
    INSERT INTO context.record_members (record_id, user_id, role) VALUES (shared, (ids->>rule.name)::uuid, rule.role);
    INSERT INTO context.circle_members (circle, user_id, role) VALUES
      ('m_circle', (ids->>rule.name)::uuid, rule.role), ('m_joint', (ids->>rule.name)::uuid, rule.role);
  END LOOP;
  INSERT INTO context.record_circles (record_id, circle, access) VALUES (shared, 'm_circle', 'read');

  -- Rows read or changed by the owner, partner, writer, reader and stranger.
  FOR rule IN SELECT * FROM (VALUES
    ('find a record', '{1,1,1,1,0}'::integer[],
      $q$SELECT FROM context.records WHERE id = $1$q$),
    ('read a record', '{1,1,1,1,0}',
      $q$SELECT FROM context.record_texts JOIN context.record_versions USING (record_id) WHERE record_id = $1$q$),
    ('read an archived private record', '{1,0,0,0,0}',
      $q$SELECT FROM context.records WHERE title = 'Old'$q$),
    ('edit a record', '{1,1,1,0,0}',
      $q$SELECT FROM (SELECT pg_temp.save($1, p_body => 'x') AS revision) s WHERE revision = 2$q$),
    -- An update that reads a column also needs read access. This one shows blind writes.
    ('change everything', '{3,2,2,1,1}',
      $q$UPDATE context.records SET external_key = NULL$q$),
    ('archive a record', '{1,1,0,0,0}',
      $q$UPDATE context.records SET archived_at = now() WHERE id = $1$q$),
    ('share a record', '{1,1,0,0,0}',
      $q$INSERT INTO context.record_members (record_id, user_id, role) VALUES ($1, ($2->>'m_new')::uuid, 'read')$q$),
    ('change a role on a record', '{1,1,0,0,0}',
      $q$UPDATE context.record_members SET role = 'write' WHERE record_id = $1 AND user_id = ($2->>'m_guest')::uuid$q$),
    ('promote themselves on a record', '{0,0,0,0,0}',
      $q$UPDATE context.record_members SET role = 'owner' WHERE record_id = $1 AND user_id = context.acting_user_id() AND role <> 'owner'$q$),
    ('remove a reader from a record', '{1,1,0,0,0}',
      $q$DELETE FROM context.record_members WHERE record_id = $1 AND user_id = ($2->>'m_guest')::uuid$q$),
    ('remove the partner from a record', '{0,1,0,0,0}',
      $q$DELETE FROM context.record_members WHERE record_id = $1 AND user_id = ($2->>'m_partner')::uuid$q$),
    ('change a link', '{1,1,0,0,0}',
      $q$UPDATE context.record_circles SET access = 'write' WHERE record_id = $1$q$),
    ('unlink a record', '{1,1,0,0,0}',
      $q$DELETE FROM context.record_circles WHERE record_id = $1$q$),
    ('link their own record', '{1,1,1,0,0}',
      $q$INSERT INTO context.record_circles (record_id, circle, access) SELECT id, 'm_circle', 'read' FROM context.records WHERE title = 'Own'$q$),
    ('move their own record into a circle', '{1,1,1,0,0}',
      $q$UPDATE context.records SET space = 'm_circle' WHERE title = 'Own'$q$),
    ('invite to a circle', '{1,1,0,0,0}',
      $q$INSERT INTO context.circle_members (circle, user_id, role) VALUES ('m_circle', ($2->>'m_new')::uuid, 'read')$q$),
    ('change a role in a circle', '{1,1,0,0,0}',
      $q$UPDATE context.circle_members SET role = 'write' WHERE circle = 'm_circle' AND user_id = ($2->>'m_guest')::uuid$q$),
    ('promote themselves in a circle', '{0,0,0,0,0}',
      $q$UPDATE context.circle_members SET role = 'owner' WHERE circle = 'm_circle' AND user_id = context.acting_user_id() AND role <> 'owner'$q$),
    ('remove a reader from a circle', '{1,1,0,0,0}',
      $q$DELETE FROM context.circle_members WHERE circle = 'm_circle' AND user_id = ($2->>'m_guest')::uuid$q$),
    ('remove the partner from a circle', '{0,1,0,0,0}',
      $q$DELETE FROM context.circle_members WHERE circle = 'm_circle' AND user_id = ($2->>'m_partner')::uuid$q$),
    ('archive a circle', '{1,1,0,0,0}',
      $q$UPDATE context.circles SET archived_at = now() WHERE name = 'm_circle'$q$)
  ) t(action, expected, query) LOOP
    changed := '{}';
    FOREACH person IN ARRAY people LOOP
      BEGIN
        PERFORM set_config('myctx.user_id', ids->>person, true);
        EXECUTE rule.query USING shared, ids;
        GET DIAGNOSTICS n = ROW_COUNT;
        -- Undo it, so that everyone starts from the same state.
        RAISE EXCEPTION USING ERRCODE = 'UNDO0';
      EXCEPTION
        WHEN SQLSTATE 'UNDO0' THEN NULL;
        WHEN insufficient_privilege OR check_violation THEN n := 0;
      END;
      changed := changed || n;
    END LOOP;
    IF changed <> rule.expected THEN
      problems := problems || format(E'\n%s, %s: %s, expected %s', kind, rule.action, changed, rule.expected);
    END IF;
  END LOOP;

  -- Joint ownership is for the owners of the circle only.
  PERFORM set_config('myctx.user_id', ids->>'m_partner', true);
  INSERT INTO context.record_circles (record_id, circle, access)
    SELECT id, 'm_joint', 'write' FROM context.records WHERE title = 'Own';
  IF (SELECT array_agg(u.key ORDER BY u.key) FROM context.record_members m
      JOIN context.records d ON d.id = m.record_id JOIN jsonb_each_text(ids) u ON u.value = m.user_id::text
      WHERE d.space = 'm_partner') IS DISTINCT FROM '{m_owner,m_partner}' THEN
    RAISE EXCEPTION 'FAIL: wrong joint owners';
  END IF;

  -- An archived circle no longer selects records for an agent, even if its user still owns them.
  PERFORM set_config('myctx.user_id', ids->>'m_owner', true);
  PERFORM set_config('myctx.scopes', 'context:read', true);
  PERFORM set_config('myctx.caller', '', true);
  SELECT id INTO aid FROM context.observe_agent(
    '{"client_id":"app","issuer":"https://example.com","subject":"user"}', extract(epoch FROM now())::bigint + 600);
  PERFORM set_config('myctx.scopes', 'console:full', true);
  IF NOT context.set_agent_access(aid, 0, true, 'read', 'read', '{}', '{m_circle}') THEN RAISE EXCEPTION 'FAIL: limit refused'; END IF;
  FOREACH n IN ARRAY '{1,0}'::integer[] LOOP
    PERFORM set_config('myctx.agent_id', aid, true);
    PERFORM set_config('myctx.scopes', 'context:read', true);
    IF (SELECT count(*) FROM context.records) <> n THEN RAISE EXCEPTION 'FAIL: the agent should see % records', n; END IF;
    PERFORM set_config('myctx.agent_id', '', true);
    PERFORM set_config('myctx.scopes', 'console:full', true);
    UPDATE context.circles SET archived_at = now() WHERE name = 'm_circle';
  END LOOP;
  -- Start again with files.
  RAISE EXCEPTION USING ERRCODE = 'UNDO1';
  EXCEPTION WHEN SQLSTATE 'UNDO1' THEN NULL;
  END;
  END LOOP;
  IF problems <> '' THEN RAISE EXCEPTION 'FAIL: rows per role:%', problems; END IF;
END $$;
ROLLBACK;

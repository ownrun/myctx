-- What the approval of one record allows an assistant, and what it never allows.
BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/blob.sql
INSERT INTO context.users (username) VALUES ('a_mom'), ('a_dad');

DO $$
DECLARE
  mom uuid := context.resolve_user_id('a_mom');
  dad uuid := context.resolve_user_id('a_dad');
  aid text := repeat('a', 64);
  every text := 'context:read,context:write,vault:read,vault:write,sharing:write';
  doc uuid;
  file uuid;
  dads uuid;
  item record;
  attempt text;
  got text;
  n bigint;
  problems text := '';
BEGIN
  PERFORM set_config('myctx.scopes', 'console:full', true), set_config('myctx.user_id', dad::text, true);
  SET LOCAL ROLE myctx_request;
  dads := context.add_record('document', 'a_dad', 'Read only', 'text');
  INSERT INTO context.record_members (record_id, user_id, role) VALUES (dads, mom, 'read');
  PERFORM set_config('myctx.user_id', mom::text, true);
  INSERT INTO context.circles (name) VALUES ('a_home');
  doc := context.add_record('document', 'a_mom', 'Bank', p_sensitive => true, p_sealed => pg_temp.seal('text'));
  file := context.add_record('file', 'a_mom', 'Pass', p_sensitive => true, p_sealed => pg_temp.seal(''), p_mime => 'text/plain', p_checksum => pg_temp.blob('x'));
  RESET ROLE;
  INSERT INTO context.agents (user_id, agent_id, issuer, subject, client_id, default_name)
    VALUES (mom, aid, 'https://id.example.com', 'mom', 'known', 'Helper');
  -- An approval of someone else, or for another assistant, never counts.
  INSERT INTO context.agents (user_id, agent_id, default_name) VALUES (mom, repeat('b', 64), 'Other'), (dad, aid, 'Helper');
  INSERT INTO context.record_grants (user_id, record_id, agent_id, asked, level, granted_at) VALUES
    (mom, doc, repeat('b', 64), 'edit', 'edit', now()), (dad, dads, aid, 'edit', 'edit', now());

  FOR item IN SELECT * FROM (VALUES
    ('no approval', doc, NULL, NULL, 'token', every, 'known', NULL, false),
    ('asked, not decided', doc, '', NULL, 'token', every, 'known', NULL, false),
    ('read', doc, 'read', NULL, 'token', every, 'known', 'read', false),
    ('edit', doc, 'edit', NULL, 'token', every, 'known', 'edit', true),
    ('edit a file', file, 'edit', NULL, 'token', every, 'known', 'edit', true),
    ('ended', doc, 'edit', '-1 second', 'token', every, 'known', NULL, false),
    ('another token of a known app', doc, 'edit', '1 hour', 'other', every, 'known', 'edit', true),
    -- An app that cannot be identified: only the token that asked, and never for good.
    ('unknown app', doc, 'edit', '1 hour', 'token', every, 'external-as', 'edit', true),
    ('unknown app, other token', doc, 'edit', '1 hour', 'other', every, 'external-as', NULL, false),
    ('unknown app, no end', doc, 'edit', NULL, 'token', every, 'external-as', NULL, false),
    -- The sign-in must allow it too.
    ('document without its right to read', doc, 'edit', NULL, 'token', 'vault:read,vault:write', 'known', NULL, false),
    ('document without its right to write', doc, 'edit', NULL, 'token', 'context:read,vault:read,vault:write', 'known', 'edit', false),
    ('file without its right to read', file, 'edit', NULL, 'token', 'context:read,context:write', 'known', NULL, false),
    ('file without its right to write', file, 'edit', NULL, 'token', 'vault:read,context:read,context:write', 'known', 'edit', false),
    -- So must the role of the person.
    ('reader', dads, 'edit', NULL, 'token', every, 'known', 'edit', false)
  ) c (what, record, level, ends, binding, scopes, client, expected, edits) LOOP
    UPDATE context.agents SET client_id = item.client, default_name = CASE item.client WHEN 'known' THEN 'Helper' END,
      level = 'find' WHERE user_id = mom AND agent_id = aid;
    DELETE FROM context.record_grants WHERE user_id = mom AND agent_id = aid;
    IF item.level IS NOT NULL THEN
      INSERT INTO context.record_grants (user_id, record_id, agent_id, asked, level, granted_at, ends_at, binding)
      VALUES (mom, item.record, aid, 'edit', nullif(item.level, ''), CASE item.level WHEN '' THEN NULL ELSE now() END, clock_timestamp() + item.ends::interval, 'token');
    END IF;
    PERFORM set_config('myctx.agent_id', aid, true), set_config('myctx.scopes', item.scopes, true),
      set_config('myctx.secret_client', jsonb_build_object('binding', item.binding)::text, true);
    SET LOCAL ROLE myctx_request;
    IF context.my_grant(item.record) IS DISTINCT FROM item.expected OR context.may_edit(item.record) IS DISTINCT FROM item.edits THEN
      problems := problems || format(E'\n%s: approval %s, edit %s', item.what, context.my_grant(item.record), context.may_edit(item.record));
    END IF;
    -- No approval opens the tables. Reading goes through a function that writes it down.
    IF context.may_read(item.record) OR EXISTS (SELECT FROM context.record_texts) OR EXISTS (SELECT FROM context.record_versions)
       OR EXISTS (SELECT FROM context.blobs) THEN
      problems := problems || format(E'\n%s: the text is open', item.what);
    END IF;
    RESET ROLE;
  END LOOP;

  DELETE FROM context.record_grants WHERE user_id = mom AND agent_id = aid;
  INSERT INTO context.record_grants (user_id, record_id, agent_id, asked, level, granted_at)
    VALUES (mom, doc, aid, 'edit', 'edit', now()), (mom, file, aid, 'edit', 'edit', now());
  PERFORM set_config('myctx.scopes', every, true), set_config('myctx.secret_client', '{"binding":"token"}', true);
  SET LOCAL ROLE myctx_request;
  -- It allows to change the text and contents, and stays sensitive.
  PERFORM pg_temp.save(doc, p_body => 'changed'), pg_temp.replace_file(file, 'text/plain', pg_temp.blob('y'));
  IF (SELECT count(*) FROM context.records WHERE sensitive AND revision = 2) <> 2 THEN
    problems := problems || E'\nan approval to edit did not allow to save';
  END IF;
  -- Everything else needs the person.
  FOREACH attempt IN ARRAY ARRAY[
    'UPDATE context.records SET archived_at = now()',
    'UPDATE context.records SET space = ''a_home''',
    'UPDATE context.records SET external_key = ''k''',
    format('SELECT context.set_sensitive(%L, 2, false)', doc),
    format('SELECT context.set_sensitive(%L, 2, false)', file),
    format('INSERT INTO context.record_members (record_id, user_id, role) VALUES (%L, %L, ''read'')', doc, dad),
    format('INSERT INTO context.record_circles (record_id, circle, access) VALUES (%L, ''a_home'', ''read'')', file)
  ] LOOP
    BEGIN
      EXECUTE attempt;
      GET DIAGNOSTICS n = ROW_COUNT;
      RAISE EXCEPTION USING ERRCODE = 'UNDO0';
    EXCEPTION
      WHEN SQLSTATE 'UNDO0' THEN NULL;
      WHEN insufficient_privilege THEN n := 0;
    END;
    IF n > 0 THEN problems := problems || format(E'\nan approval to edit allowed %s', attempt); END IF;
  END LOOP;

  -- An approval goes on while the record is archived, but nobody can change it before a restore.
  PERFORM set_config('myctx.agent_id', '', true), set_config('myctx.scopes', 'console:full', true);
  UPDATE context.records SET archived_at = now() WHERE id = doc;
  RESET ROLE;
  PERFORM set_config('myctx.agent_id', aid, true), set_config('myctx.scopes', every, true);
  SET LOCAL ROLE myctx_request;
  IF context.my_grant(doc) IS DISTINCT FROM 'edit' THEN problems := problems || E'\nan approval ended when its record was archived'; END IF;
  BEGIN
    PERFORM pg_temp.save(doc, p_body => 'archived');
    problems := problems || E'\nan approval changed an archived record';
  EXCEPTION WHEN check_violation THEN NULL;
  END;
  IF problems <> '' THEN RAISE EXCEPTION 'FAIL:%', problems; END IF;
END $$;
ROLLBACK;

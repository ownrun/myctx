-- The text of a sensitive record is stored encrypted in every version, whatever the server sends, and that of an
-- ordinary one is readable.
BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/blob.sql
INSERT INTO context.users (username) VALUES ('se_mom'), ('se_dad');

-- What the database has of a record: r for a readable text, s for an encrypted one, current text first.
CREATE FUNCTION pg_temp.stored(p_id uuid) RETURNS text LANGUAGE sql SECURITY DEFINER AS $$
  SELECT (SELECT CASE WHEN t.sealed IS NULL THEN 'r ' || t.body ELSE 's ' || t.body || pg_temp.unseal(t.sealed) END
      FROM context.record_texts t WHERE t.record_id = p_id) || ' | '
    || (SELECT string_agg(CASE WHEN v.sealed IS NULL THEN 'r ' || v.body ELSE 's ' || v.body || pg_temp.unseal(v.sealed) END, ', ' ORDER BY v.version)
      FROM context.record_versions v WHERE v.record_id = p_id)
$$;
CREATE FUNCTION pg_temp.used() RETURNS bigint LANGUAGE sql SECURITY DEFINER AS $$
  SELECT used FROM context.quota_usage WHERE user_id = context.resolve_user_id('se_mom') AND resource = 'content_bytes'
$$;

DO $$
DECLARE
  mom uuid := context.resolve_user_id('se_mom');
  dad uuid := context.resolve_user_id('se_dad');
  doc uuid;
  file uuid;
  now_at integer;
  before bigint;
  first uuid;
  attempt record;
  problems text := '';
BEGIN
  PERFORM set_config('myctx.scopes', 'console:full', true), set_config('myctx.user_id', mom::text, true);
  SET LOCAL ROLE myctx_request;
  doc := context.add_record('document', 'se_mom', 'Bank', 'one');
  first := pg_temp.current_version(doc);
  PERFORM pg_temp.save(doc, p_body => 'two');
  PERFORM pg_temp.save(doc, p_body => 'one');
  file := context.add_record('file', 'se_mom', 'pass.txt', 'front', p_mime => 'text/plain', p_checksum => pg_temp.blob('x'));
  PERFORM pg_temp.save(file, p_body => 'back');
  PERFORM pg_temp.page(file, 1, 'the page');

  -- An owner from now on cannot see the first versions, but they are encrypted too.
  INSERT INTO context.record_members (record_id, user_id, role) VALUES (doc, dad, 'owner'), (file, dad, 'owner');
  PERFORM set_config('myctx.user_id', dad::text, true);
  before := pg_temp.used();
  PERFORM pg_temp.sensitive(doc), pg_temp.sensitive(file);
  IF pg_temp.stored(doc) <> 's one | s one, s two, s one' OR pg_temp.stored(file) <> 's back | s front, s back' THEN
    problems := problems || format(E'\nsensitive: %s; %s', pg_temp.stored(doc), pg_temp.stored(file));
  END IF;
  IF pg_temp.used() <> before THEN problems := problems || E'\nthe quota counts an encrypted text differently'; END IF;
  RESET ROLE;
  IF EXISTS (SELECT FROM context.record_pages WHERE record_id = file)
     OR EXISTS (SELECT FROM context.preview_passages WHERE record_id IN (doc, file))
     OR EXISTS (SELECT FROM context.record_words WHERE record_id IN (doc, file) AND terms @@ 'one | front | back') THEN
    problems := problems || E'\nreadable words of a sensitive text are left';
  END IF;
  SET LOCAL ROLE myctx_request;

  -- The same text is no change, another one is.
  SELECT revision INTO now_at FROM context.records WHERE id = doc;
  IF pg_temp.save(doc, p_body => 'one') <> now_at THEN problems := problems || E'\nthe same text was a change'; END IF;
  IF pg_temp.save(doc, p_body => 'three') <> now_at + 1 THEN problems := problems || E'\na new text was no change'; END IF;
  IF pg_temp.used() <> before + 2 THEN problems := problems || E'\nthe quota did not count a longer text'; END IF;
  -- A new name keeps the text, and going back brings the old one.
  PERFORM pg_temp.save(doc, p_title => 'Bank codes');
  PERFORM set_config('myctx.user_id', mom::text, true);
  PERFORM context.restore_version(doc, now_at + 2, first);
  PERFORM pg_temp.replace_file(file, 'text/plain', pg_temp.blob('y'));
  IF pg_temp.stored(doc) <> 's one | s one, s two, s one, s three, s three, s one' OR pg_temp.stored(file) <> 's back | s front, s back, s back' THEN
    problems := problems || format(E'\nafter saves: %s; %s', pg_temp.stored(doc), pg_temp.stored(file));
  END IF;
  IF (SELECT string_agg(pg_temp.unseal(sealed) || body, ',' ORDER BY version) FROM context.record_history WHERE record_id = doc)
     IS DISTINCT FROM 'one,two,one,three,three,one' THEN
    problems := problems || E'\nthe history does not return the encrypted texts';
  END IF;

  -- PostgreSQL refuses a mistake of the server.
  FOR attempt IN SELECT * FROM (VALUES
      ('add a readable one', 'SELECT context.add_record(''document'', ''se_mom'', ''A'', ''pin'', p_sensitive => true)'),
      ('add both', 'SELECT context.add_record(''document'', ''se_mom'', ''A'', ''pin'', p_sensitive => true, p_sealed => pg_temp.seal(''pin''))'),
      ('add an encrypted ordinary one', 'SELECT context.add_record(''document'', ''se_mom'', ''A'', p_sealed => pg_temp.seal(''pin''))'),
      ('add text as encrypted', 'SELECT context.add_record(''document'', ''se_mom'', ''A'', p_sensitive => true, p_sealed => convert_to(repeat(''pin'', 20), ''UTF8''))'),
      ('save a readable one', 'SELECT context.save_record(r.id, r.revision, NULL, NULL, p_body => ''pin'') FROM context.records r WHERE id = $1'),
      ('add a page', 'SELECT pg_temp.page($2, 1, ''the page'')'),
      ('convert nothing', 'SELECT context.set_sensitive(r.id, r.revision, false) FROM context.records r WHERE id = $1'),
      ('convert a part', 'SELECT context.set_sensitive(r.id, r.revision, false, p_records => ARRAY[r.id], p_bodies => ARRAY[''one''],
         p_sealed => ARRAY[pg_temp.seal(''one'')]) FROM context.records r WHERE id = $1')
    ) a (what, query) LOOP
    BEGIN
      EXECUTE attempt.query USING doc, file;
      problems := problems || E'\naccepted: ' || attempt.what;
    EXCEPTION WHEN check_violation OR insufficient_privilege THEN NULL;
    END;
  END LOOP;

  PERFORM pg_temp.sensitive(doc, false), pg_temp.sensitive(file, false);
  IF pg_temp.stored(doc) <> 'r one | r one, r two, r one, r three, r three, r one' OR pg_temp.stored(file) <> 'r back | r front, r back, r back' THEN
    problems := problems || format(E'\nordinary: %s; %s', pg_temp.stored(doc), pg_temp.stored(file));
  END IF;
  IF problems <> '' THEN RAISE EXCEPTION 'FAIL:%', problems; END IF;
END $$;

-- Only an owner gets the texts to convert, and with an assistant only to make the record sensitive.
DO $$
DECLARE
  aid text := repeat('b', 64);
  mom uuid := context.resolve_user_id('se_mom');
  doc uuid;
  attempt record;
  n integer;
BEGIN
  RESET ROLE;
  INSERT INTO context.agents (user_id, agent_id, default_name) VALUES (mom, aid, 'Helper');
  SELECT id INTO doc FROM context.records WHERE space = 'se_mom' AND kind = 'document';
  PERFORM set_config('myctx.user_id', context.resolve_user_id('se_dad')::text, true);
  UPDATE context.record_members SET role = 'write' WHERE record_id = doc AND user_id <> mom;
  SET LOCAL ROLE myctx_request;
  FOR attempt IN SELECT * FROM (VALUES
      ('se_mom', 'context:read,context:write', aid, 0, true), ('se_mom', 'context:read', aid, 0, false),
      ('se_mom', 'console:full', NULL, 0, true), ('se_mom', 'console:full', NULL, 1, false), ('se_dad', 'console:full', NULL, 0, false),
      ('se_mom', 'context:read,context:write,vault:read,vault:write', NULL, 0, false), ('se_mom', 'console:full', aid, 0, true)
    ) a (person, scopes, agent, late, allowed) LOOP
    PERFORM set_config('myctx.user_id', mom::text, true), set_config('myctx.scopes', 'console:full', true), set_config('myctx.agent_id', '', true);
    SELECT revision - attempt.late INTO n FROM context.records WHERE id = doc;
    PERFORM set_config('myctx.user_id', context.resolve_user_id(attempt.person)::text, true), set_config('myctx.scopes', attempt.scopes, true),
      set_config('myctx.agent_id', attempt.agent, true);
    BEGIN
      SELECT count(*) INTO n FROM context.texts_to_convert(ARRAY[doc], ARRAY[n], true);
    EXCEPTION WHEN insufficient_privilege OR check_violation THEN n := 0;
    END;
    IF (n > 0) <> attempt.allowed THEN RAISE EXCEPTION 'FAIL: % got % texts', attempt, n; END IF;
  END LOOP;
END $$;
ROLLBACK;

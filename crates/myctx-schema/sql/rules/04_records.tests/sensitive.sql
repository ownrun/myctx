-- Only an owner makes a record sensitive, also with an assistant that may change it. Only the console makes it
-- ordinary. An assistant can archive and restore a sensitive one or stop sharing it, but never moves or shares it.
BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/blob.sql
INSERT INTO context.users (username) VALUES ('fp_owner'), ('fp_writer'), ('fp_reader');

DO $$
DECLARE
  aid text := repeat('a', 64);
  writers text := repeat('b', 64);
  every text := 'context:read,context:write,vault:read,vault:write,sharing:write';
  doc uuid;
  file uuid;
  attempt record;
  n integer;
  of_file integer;
  seen integer[];
  detail text;
  problems text := '';
BEGIN
  INSERT INTO context.agents (user_id, agent_id, issuer, subject, client_id, default_name) VALUES
    (context.resolve_user_id('fp_owner'), aid, 'https://id.example.com', 'owner', 'known', 'Helper'),
    (context.resolve_user_id('fp_writer'), writers, 'https://id.example.com', 'writer', 'known', 'Helper');
  PERFORM set_config('myctx.scopes', 'console:full', true);
  PERFORM set_config('myctx.user_id', context.resolve_user_id('fp_owner')::text, true);
  SET LOCAL ROLE myctx_request;
  INSERT INTO context.circles (name) VALUES ('fp_home');
  doc := context.add_record('document', 'fp_owner', 'Bank', 'The number is 5.', p_aliases => ARRAY['account']);
  file := context.add_record('file', 'fp_owner', 'Pass', p_mime => 'text/plain', p_checksum => pg_temp.blob('x'));
  INSERT INTO context.record_members (record_id, user_id, role)
    SELECT r.id, context.resolve_user_id(p.name), p.role FROM context.records r, (VALUES ('fp_writer', 'write'), ('fp_reader', 'read')) p (name, role);

  FOR attempt IN SELECT * FROM (VALUES
      ('fp_owner', 'console:full', NULL, 'both'), ('fp_owner', every, NULL, ''), ('fp_owner', 'console:full', aid, 'mark'),
      ('fp_owner', every, aid, 'mark'), ('fp_owner', 'context:read,vault:read', aid, ''), ('fp_writer', every, writers, ''),
      ('fp_writer', 'console:full', NULL, ''), ('fp_reader', 'console:full', NULL, '')
    ) p (person, scopes, agent, can), (VALUES (doc), (file)) r (id), (VALUES (true), (false)) s (before) LOOP
    PERFORM set_config('myctx.user_id', context.resolve_user_id('fp_owner')::text, true), set_config('myctx.scopes', 'console:full', true),
      set_config('myctx.agent_id', '', true);
    PERFORM pg_temp.sensitive(attempt.id, attempt.before);
    PERFORM set_config('myctx.user_id', context.resolve_user_id(attempt.person)::text, true), set_config('myctx.scopes', attempt.scopes, true),
      set_config('myctx.agent_id', attempt.agent, true);
    BEGIN
      n := pg_temp.sensitive(attempt.id, NOT attempt.before);
    EXCEPTION WHEN insufficient_privilege THEN n := 0;
    END;
    IF (n > 0) IS DISTINCT FROM (attempt.can = 'both' OR attempt.can = 'mark' AND NOT attempt.before) THEN problems := problems || format(E'\n%s: revision %s', attempt, n); END IF;
  END LOOP;

  RESET ROLE;
  UPDATE context.records SET external_key = 'thread:' || replace(id::text, '-', '') || ':1' WHERE id IN (doc, file);
  SET LOCAL ROLE myctx_request;
  -- What an assistant with all rights does with a record that is ordinary. If it is sensitive, only what takes it away.
  FOR attempt IN SELECT * FROM (VALUES
      ('archive', 'UPDATE context.records SET archived_at = now() WHERE id = $1'),
      ('move', 'UPDATE context.records SET space = ''fp_home'' WHERE id = $1'),
      ('change the import key', 'UPDATE context.records SET external_key = NULL WHERE id = $1'),
      ('share', 'INSERT INTO context.record_circles (record_id, circle, access) VALUES ($1, ''fp_home'', ''read'')'),
      ('stop sharing', 'DELETE FROM context.record_members WHERE record_id = $1 AND role <> ''owner'''),
      ('save', 'SELECT pg_temp.save($1, p_title => ''Other'')')
    ) a (what, query), (VALUES (doc), (file)) r (id), (VALUES (true), (false)) s (sensitive) LOOP
    PERFORM set_config('myctx.user_id', context.resolve_user_id('fp_owner')::text, true), set_config('myctx.scopes', 'console:full', true),
      set_config('myctx.agent_id', '', true);
    PERFORM pg_temp.sensitive(attempt.id, attempt.sensitive);
    PERFORM set_config('myctx.scopes', every, true), set_config('myctx.agent_id', aid, true);
    BEGIN
      EXECUTE attempt.query USING attempt.id;
      GET DIAGNOSTICS n = ROW_COUNT;
      RAISE EXCEPTION USING ERRCODE = 'UNDO0';
    EXCEPTION
      WHEN SQLSTATE 'UNDO0' THEN NULL;
      WHEN insufficient_privilege THEN n := 0;
    END;
    IF (n > 0) = (attempt.sensitive AND attempt.what NOT IN ('archive', 'stop sharing')) THEN
      problems := problems || format(E'\nan assistant: %s, sensitive %s, changed %s', attempt.what, attempt.sensitive, n);
    END IF;
  END LOOP;

  PERFORM set_config('myctx.scopes', 'console:full', true), set_config('myctx.agent_id', '', true);
  PERFORM pg_temp.sensitive(doc);
  PERFORM set_config('myctx.scopes', every, true), set_config('myctx.agent_id', aid, true);
  UPDATE context.records SET archived_at = now() WHERE id = doc;
  UPDATE context.records SET archived_at = NULL WHERE id = doc;
  IF NOT FOUND OR EXISTS (SELECT FROM context.records WHERE archived_at IS NOT NULL) THEN
    problems := problems || E'\nan assistant did not restore a sensitive record';
  END IF;
  -- Not below the level Edit.
  RESET ROLE;
  UPDATE context.agents SET level = 'read' WHERE agent_id = aid;
  UPDATE context.records SET archived_at = now() WHERE id = doc;
  SET LOCAL ROLE myctx_request;
  UPDATE context.records SET archived_at = NULL WHERE id = doc;
  IF FOUND THEN problems := problems || E'\nan assistant that may only read restored a record'; END IF;
  RESET ROLE;
  UPDATE context.agents SET level = 'edit' WHERE agent_id = aid;
  UPDATE context.records SET archived_at = NULL WHERE id = doc;
  SET LOCAL ROLE myctx_request;

  -- It can add a sensitive record, and then only find it.
  n := pg_temp.sensitive(context.add_record('document', 'fp_owner', 'Mine'));
  file := context.add_record('document', 'fp_owner', 'Hers', p_sensitive => true, p_sealed => pg_temp.seal('pin'));
  IF NOT EXISTS (SELECT FROM context.records WHERE id = file) OR EXISTS (SELECT FROM context.record_texts WHERE record_id = file) THEN
    problems := problems || E'\nan assistant cannot find the sensitive record it added, or reads it';
  END IF;
  PERFORM context.set_record_key(file, 'hers');
  -- For the import key it needs an approval to edit, also without the function.
  BEGIN
    UPDATE context.records SET external_key = NULL WHERE id = doc AND external_key IS NOT NULL;
    problems := problems || E'\nan assistant changed the import key of a sensitive record directly';
  EXCEPTION WHEN insufficient_privilege THEN
    GET STACKED DIAGNOSTICS detail = PG_EXCEPTION_DETAIL;
    IF detail <> '' THEN problems := problems || format(E'\nthe import key asks for %s, not for an approval', detail); END IF;
  END;
  BEGIN
    PERFORM context.set_import_key(doc, NULL);
    problems := problems || E'\nan assistant changed the import key of a sensitive record without an approval';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RESET ROLE;
  INSERT INTO context.record_grants (user_id, record_id, agent_id, asked, level, granted_at)
    VALUES (context.resolve_user_id('fp_owner'), doc, aid, 'edit', 'edit', now());
  SET LOCAL ROLE myctx_request;
  -- Not while the document is archived.
  UPDATE context.records SET archived_at = now() WHERE id = doc;
  BEGIN
    PERFORM context.set_import_key(doc, NULL);
    problems := problems || E'\nthe import key of an archived record changed';
  EXCEPTION WHEN check_violation THEN
    GET STACKED DIAGNOSTICS detail = PG_EXCEPTION_DETAIL;
    IF detail <> 'record_archived' THEN problems := problems || format(E'\nwrong reason: %s', detail); END IF;
  END;
  UPDATE context.records SET archived_at = NULL WHERE id = doc;
  PERFORM context.set_import_key(doc, NULL);
  IF (SELECT external_key FROM context.records WHERE id = doc) IS NOT NULL THEN
    problems := problems || E'\nan approval to edit does not cover the import key';
  END IF;
  RESET ROLE;
  DELETE FROM context.record_grants;
  SET LOCAL ROLE myctx_request;
  PERFORM set_config('myctx.scopes', 'context:read', true);
  BEGIN
    PERFORM context.set_record_key(file, 'other');
    problems := problems || E'\nan assistant that only reads set a key';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  SELECT id INTO file FROM context.records WHERE kind = 'file';

  -- Aliases tell what a text is about, so a sensitive one has none.
  PERFORM set_config('myctx.scopes', 'console:full', true), set_config('myctx.agent_id', '', true);
  PERFORM pg_temp.sensitive(doc, false);
  PERFORM pg_temp.save(doc, p_aliases => ARRAY['account']);
  IF (SELECT search_aliases FROM context.record_texts WHERE record_id = doc) IS DISTINCT FROM ARRAY['account'] THEN
    problems := problems || E'\nan ordinary document lost its aliases';
  END IF;
  PERFORM pg_temp.sensitive(doc);
  PERFORM pg_temp.save(doc, p_aliases => ARRAY['account']);
  IF (SELECT search_aliases FROM context.record_texts WHERE record_id = doc) <> '{}' THEN
    problems := problems || E'\na sensitive document has aliases';
  END IF;
  -- It works on an archived record, and only on the current state.
  UPDATE context.records SET archived_at = now() WHERE id = file;
  PERFORM pg_temp.sensitive(file);
  BEGIN
    PERFORM pg_temp.sensitive(file, 1, false);
    problems := problems || E'\nan old revision was accepted';
  EXCEPTION WHEN check_violation THEN NULL;
  END;

  -- A document changes together with its files, or nothing changes. The caller must have seen all of them.
  UPDATE context.records SET archived_at = NULL WHERE id = file;
  PERFORM pg_temp.sensitive(doc, false), pg_temp.sensitive(file, false);
  SELECT revision INTO n FROM context.records WHERE id = doc;
  SELECT revision INTO of_file FROM context.records WHERE id = file;
  FOREACH seen SLICE 1 IN ARRAY ARRAY[[n - 1, of_file], [n, of_file - 1], [n, NULL]] LOOP
    BEGIN
      PERFORM pg_temp.sensitive(doc, seen[1], true, ARRAY[file], ARRAY[seen[2]]);
      problems := problems || E'\nan old revision was accepted with a file: ' || seen::text;
    EXCEPTION WHEN check_violation THEN NULL;
    END;
  END LOOP;
  n := pg_temp.sensitive(doc, n, true, ARRAY[file], ARRAY[of_file]);
  IF n IS DISTINCT FROM (SELECT revision FROM context.records WHERE id = doc)
     OR EXISTS (SELECT FROM context.records WHERE id IN (doc, file) AND NOT sensitive) THEN
    problems := problems || E'\na document and its file did not become sensitive together';
  END IF;
  PERFORM set_config('myctx.user_id', context.resolve_user_id('fp_writer')::text, true);
  n := pg_temp.sensitive(context.add_record('document', 'fp_writer', 'Mine'), 1, true);
  BEGIN
    PERFORM pg_temp.sensitive(r.id, r.revision, false, ARRAY[file], ARRAY[of_file + 1]) FROM context.records r WHERE r.space = 'fp_writer';
    problems := problems || E'\na writer changed a file together with his own document';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  IF problems <> '' THEN RAISE EXCEPTION 'FAIL:%', problems; END IF;
END $$;
ROLLBACK;

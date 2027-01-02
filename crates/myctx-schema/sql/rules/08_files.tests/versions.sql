-- A version of a file never changes. A new one takes its place, and only if it replaces the current one.
-- changes.sql has what makes a new version.
BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/files.sql
\ir ../../helpers/assistants.sql
INSERT INTO context.users (username) VALUES ('v_owner'), ('v_writer'), ('v_reader'), ('v_stranger');

DO $$
DECLARE
  doc uuid;
  file uuid;
  earlier uuid;
  second uuid := uuidv7();
  latest uuid;
  person text;
  attempt record;
  state text;
  detail text;
  problems text := '';
BEGIN
  PERFORM set_config('myctx.user_id', context.resolve_user_id('v_owner')::text, true),
    set_config('myctx.scopes', 'console:full', true);
  SET LOCAL ROLE myctx_request;
  doc := context.add_record('document', 'v_owner', 'Trip');

  -- The size comes from the contents. More than 4 GiB, and nothing at all.
  PERFORM context.add_blob(repeat('a', 64), 5368709120, 'store:s/v1/a'), context.add_blob(repeat('b', 64), 0, 'store:s/v1/b');
  file := pg_temp.file(doc, 'plan.mp4', 'video/mp4', repeat('a', 64), p_description => 'The way');
  INSERT INTO context.record_members (record_id, user_id, role) VALUES
    (file, context.resolve_user_id('v_writer'), 'write'), (file, context.resolve_user_id('v_reader'), 'read');
  earlier := (SELECT id FROM context.record_versions WHERE record_id = file);
  -- The name follows only if the caller gives a new one, and the description stays.
  IF context.replace_file(file, 1, 'text/plain', repeat('b', 64), NULL, 'plan.txt', second) <> 2 THEN
    RAISE EXCEPTION 'FAIL: a replaced file must count one revision';
  END IF;
  IF (SELECT array_agg((version, filename, mime_type, size_bytes, archived_at IS NULL)::text ORDER BY version) FROM pg_temp.files)
    IS DISTINCT FROM ARRAY['(1,plan.mp4,video/mp4,5368709120,f)', '(2,plan.txt,text/plain,0,t)']
    OR (SELECT (r.title, t.body)::text FROM context.records r JOIN context.record_texts t ON t.record_id = r.id WHERE r.id = file)
      IS DISTINCT FROM '(plan.txt,"The way")' THEN
    RAISE EXCEPTION 'FAIL: wrong versions';
  END IF;
  PERFORM context.save_record(file, 2, NULL, NULL, 'notes.txt', 'Better');
  latest := pg_temp.current_version(file);

  -- Who can see a file can name it by its own ID or by a version, and learns which one is current and whether that one
  -- still has the same contents.
  FOREACH person IN ARRAY ARRAY['v_owner', 'v_writer', 'v_reader', 'v_stranger'] LOOP
    PERFORM set_config('myctx.user_id', context.resolve_user_id(person)::text, true);
    IF (SELECT array_agg(n.name || (f.record_id = file AND f.version_id = latest AND f.revision = 3)::text || ' ' || f.same_contents ORDER BY n.name)
        FROM (VALUES ('record ', file), ('current ', latest), ('document ', doc), ('earlier ', earlier), ('second ', second)) n(name, id),
          context.file_to_replace(n.id) f)
      IS DISTINCT FROM (CASE WHEN person <> 'v_stranger' THEN ARRAY['current true true', 'earlier true false', 'record true true', 'second true true'] END) THEN
      RAISE EXCEPTION 'FAIL: wrong file to replace for %', person;
    END IF;
  END LOOP;

  FOR attempt IN SELECT * FROM (VALUES
    ('replace an old state', 'v_owner', 'console:full', '23514 version_replaced',
      $q$SELECT context.replace_file($2, 2, 'text/plain', repeat('b', 64))$q$),
    ('replace a document', 'v_owner', 'console:full', '23514',
      $q$SELECT context.replace_file($1, 1, 'text/plain', repeat('b', 64))$q$),
    ('use missing contents', 'v_owner', 'console:full', '23503',
      $q$SELECT context.replace_file($2, 3, 'text/plain', repeat('c', 64))$q$),
    ('replace with nothing', 'v_owner', 'console:full', '23514',
      $q$SELECT context.replace_file($2, 3, 'text/plain', NULL)$q$),
    ('use an ID twice', 'v_owner', 'console:full', '23505',
      $q$SELECT context.replace_file($2, 3, 'text/plain', repeat('a', 64), NULL, NULL, $3)$q$),
    ('go back to the current version', 'v_owner', 'console:full', '42501',
      $q$SELECT context.restore_version($2, 3, $3)$q$),
    ('go back to a version of another record', 'v_owner', 'console:full', '42501',
      $q$SELECT context.restore_version($1, 1, (SELECT id FROM context.record_versions WHERE record_id = $2 AND version = 1))$q$),
    ('go back', 'v_owner', 'console:full', 'none',
      $q$SELECT context.restore_version($2, 3, (SELECT id FROM context.record_versions WHERE record_id = $2 AND version = 1))$q$),
    ('go back outside the console', 'v_owner', 'vault:read,vault:write', '42501',
      $q$SELECT context.restore_version($2, 3, (SELECT id FROM context.record_versions WHERE record_id = $2 AND version = 1))$q$),
    ('replace as a reader', 'v_reader', 'console:full', '42501',
      $q$SELECT context.replace_file($2, 3, 'text/plain', repeat('b', 64))$q$),
    ('replace as a stranger', 'v_stranger', 'console:full', '42501',
      $q$SELECT context.replace_file($2, 3, 'text/plain', repeat('b', 64))$q$),
    ('attach as a reader', 'v_reader', 'console:full', '42501',
      $q$SELECT context.add_record('file', 'v_reader', 'x', p_mime => 'text/plain', p_checksum => repeat('b', 64), p_attach_to => $1)$q$),
    ('attach to a file', 'v_owner', 'console:full', '42501',
      $q$SELECT context.add_record('file', 'v_owner', 'x', p_mime => 'text/plain', p_checksum => repeat('b', 64), p_attach_to => $2)$q$),
    ('replace without the scope', 'v_owner', 'vault:read,context:read,context:write', '42501',
      $q$SELECT context.replace_file($2, 3, 'text/plain', repeat('b', 64))$q$),
    ('replace as a writer', 'v_writer', 'vault:read,vault:write', 'none',
      $q$SELECT context.replace_file($2, 3, 'text/plain', repeat('a', 64))$q$),
    ('replace a removed file', 'v_owner', 'console:full', '23514 record_archived',
      $q$WITH gone AS (UPDATE context.records SET archived_at = now() WHERE id = $2 RETURNING id, revision)
         SELECT context.replace_file(id, revision, 'text/plain', repeat('b', 64)) FROM gone$q$)
  ) t(name, person, scopes, expected, query) LOOP
    state := 'none';
    BEGIN
      PERFORM set_config('myctx.user_id', context.resolve_user_id(attempt.person)::text, true),
        set_config('myctx.scopes', attempt.scopes, true);
      EXECUTE attempt.query USING doc, file, latest;
      -- Undo it, so that every attempt starts from the same state.
      RAISE EXCEPTION USING ERRCODE = 'UNDO0';
    EXCEPTION
      WHEN SQLSTATE 'UNDO0' THEN NULL;
      WHEN OTHERS THEN
        GET STACKED DIAGNOSTICS detail = PG_EXCEPTION_DETAIL;
        state := SQLSTATE || CASE WHEN detail IN ('version_replaced', 'record_archived') THEN ' ' || detail ELSE '' END;
    END;
    IF state <> attempt.expected THEN
      problems := problems || format(E'\n%s: %s, expected %s', attempt.name, state, attempt.expected);
    END IF;
  END LOOP;

  -- The tables refuse it too, for code with owner rights.
  RESET ROLE;
  FOR attempt IN SELECT * FROM (VALUES
    ('a second current version', 'INSERT INTO context.record_versions (record_id, kind, version, title, body, tags, mime_type, checksum)
      VALUES ($2, ''file'', 4, ''x'', '''', ''{}'', ''text/plain'', repeat(''b'', 64))'),
    ('a file version of a document', 'INSERT INTO context.record_versions (record_id, kind, version, title, body, tags, mime_type, checksum, replaced_at)
      VALUES ($1, ''file'', 3, ''x'', '''', ''{}'', ''text/plain'', repeat(''b'', 64), now())'),
    ('a current version without tags', 'UPDATE context.record_versions SET tags = NULL WHERE id = $3'),
    ('dates without tags', 'UPDATE context.record_versions SET tags = NULL, ends_on = now() WHERE record_id = $2 AND version = 1'),
    ('contents in a document version', 'UPDATE context.record_versions SET checksum = repeat(''b'', 64) WHERE record_id = $1'),
    ('the current version in the trash', 'UPDATE context.record_versions SET purge_at = now() WHERE id = $3')
  ) t(name, query) LOOP
    state := 'none';
    BEGIN
      EXECUTE attempt.query USING doc, file, latest;
      RAISE EXCEPTION USING ERRCODE = 'UNDO0';
    EXCEPTION
      WHEN SQLSTATE 'UNDO0' THEN NULL;
      WHEN integrity_constraint_violation OR unique_violation OR foreign_key_violation OR check_violation THEN state := SQLSTATE;
    END;
    IF state = 'none' THEN problems := problems || format(E'\nthe table allowed %s', attempt.name); END IF;
  END LOOP;
  IF problems <> '' THEN RAISE EXCEPTION 'FAIL: versions:%', problems; END IF;
END $$;

-- An assistant goes back too. With a sensitive record it needs an approval to edit.
DO $$
DECLARE
  owner uuid := context.resolve_user_id('v_owner');
  file uuid := (SELECT id FROM context.records WHERE title = 'notes.txt');
  earlier uuid := (SELECT id FROM context.record_versions WHERE record_id = file AND version = 1);
  attempt record;
BEGIN
  SET LOCAL ROLE myctx_request;
  FOR attempt IN SELECT * FROM (VALUES
    ('sensitive', owner, true, NULL, '42501'), ('sensitive, only to read', owner, true, 'read', '42501'),
    ('sensitive, to edit', owner, true, 'edit', 'allowed'),
    ('of a reader', context.resolve_user_id('v_reader'), false, NULL, '42501'), ('ordinary', owner, false, NULL, 'allowed')
  ) t (name, person, sensitive, approved, expected) LOOP
    PERFORM pg_temp.console(owner);
    PERFORM pg_temp.sensitive(file, attempt.sensitive);
    PERFORM pg_temp.assistant(attempt.person, 'Helper');
    RESET ROLE;
    DELETE FROM context.record_grants;
    INSERT INTO context.record_grants (user_id, record_id, agent_id, asked, level, granted_at)
      SELECT attempt.person, file, current_setting('myctx.agent_id'), attempt.approved, attempt.approved, now()
      WHERE attempt.approved IS NOT NULL;
    SET LOCAL ROLE myctx_request;
    PERFORM pg_temp.same('go back, ' || attempt.name, pg_temp.refusal(format(
      'SELECT context.restore_version(%L, (SELECT revision FROM context.records WHERE id = %1$L), %L)', file, earlier)), attempt.expected);
  END LOOP;
END $$;
ROLLBACK;

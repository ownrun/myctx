-- Who can add and save a record, and what a save keeps, counts and moves along.
BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/blob.sql
INSERT INTO context.users (username) VALUES ('w_mom'), ('w_dad'), ('w_lee');

DO $$
DECLARE
  mom uuid := context.resolve_user_id('w_mom');
  dad uuid := context.resolve_user_id('w_dad');
  aid text := repeat('a', 64);
  every text := 'context:read,context:write,vault:read,vault:write,sharing:write';
  sha text;
  doc uuid;
  hers uuid;
  attached uuid;
  attempt record;
  way text;
  got text;
  before uuid;
  problems text := '';
BEGIN
  INSERT INTO context.agents (user_id, agent_id, default_name) VALUES (mom, aid, 'Helper');
  PERFORM set_config('myctx.user_id', mom::text, true), set_config('myctx.scopes', 'console:full', true);
  SET LOCAL ROLE myctx_request;
  sha := pg_temp.blob('x');
  INSERT INTO context.circles (name, auto_co_own) VALUES ('w_home', false), ('w_read', false), ('w_other', false);
  INSERT INTO context.circle_members (circle, user_id, role) VALUES ('w_home', dad, 'write'), ('w_read', dad, 'read');
  doc := context.add_record('document', 'w_mom', 'Trip', 'text');
  hers := context.add_record('document', 'w_mom', 'Shared', 'text');
  INSERT INTO context.record_members (record_id, user_id, role) VALUES (hers, dad, 'write');

  -- Where a person can add something, and with what kind of rights.
  FOR attempt IN SELECT * FROM (VALUES
    ('w_dad', 'console:full', 'document', 'w_dad', true), ('w_dad', 'console:full', 'document', 'w_home', true),
    ('w_dad', 'console:full', 'document', 'w_read', false), ('w_dad', 'console:full', 'document', 'w_other', false),
    ('w_dad', 'console:full', 'document', 'w_mom', false), ('w_dad', 'console:full', 'document', 'w_nowhere', false),
    ('w_dad', 'console:full', 'file', 'w_home', true), ('w_dad', 'console:full', 'file', 'w_read', false),
    ('w_dad', 'context:read,context:write', 'document', 'w_home', true), ('w_dad', 'context:read,context:write', 'file', 'w_home', false),
    ('w_dad', 'vault:read,vault:write', 'file', 'w_home', true), ('w_dad', 'vault:read,vault:write', 'document', 'w_home', false),
    ('w_dad', 'context:read,vault:read', 'document', 'w_dad', false), ('', 'console:full', 'document', 'w_dad', false)
  ) c (person, scopes, kind, space, allowed) LOOP
    PERFORM set_config('myctx.user_id', coalesce(context.resolve_user_id(attempt.person)::text, ''), true), set_config('myctx.scopes', attempt.scopes, true);
    BEGIN
      IF attempt.kind = 'file' THEN
        PERFORM context.add_record('file', attempt.space, 'New', p_mime => 'text/plain', p_checksum => sha);
      ELSE
        PERFORM context.add_record('document', attempt.space, 'New');
      END IF;
      got := 'true';
    EXCEPTION WHEN insufficient_privilege THEN got := 'false';
    END;
    IF got::boolean <> attempt.allowed THEN problems := problems || format(E'\n%s: %s', attempt, got); END IF;
  END LOOP;

  -- Who can save, or take the locks for it before.
  FOR attempt IN SELECT * FROM (VALUES
    ('w_mom', 'console:full', doc, true), ('w_dad', 'console:full', hers, true), ('w_dad', 'context:read,context:write', hers, true),
    ('w_dad', 'context:read', hers, false), ('w_dad', 'console:full', doc, false), ('w_lee', 'console:full', hers, false)
  ) c (person, scopes, id, allowed), (VALUES ('save'), ('lock')) w (what) LOOP
    PERFORM set_config('myctx.user_id', context.resolve_user_id(attempt.person)::text, true), set_config('myctx.scopes', attempt.scopes, true);
    BEGIN
      IF attempt.what = 'save' THEN
        PERFORM context.save_record(attempt.id, 1, NULL, NULL, p_body => 'new');
      ELSE
        PERFORM context.lock_to_edit(attempt.id, 1);
      END IF;
      RAISE EXCEPTION USING ERRCODE = 'UNDO0';
    EXCEPTION WHEN insufficient_privilege THEN got := 'false'; WHEN SQLSTATE 'UNDO0' THEN got := 'true';
    END;
    IF got::boolean <> attempt.allowed THEN problems := problems || format(E'\n%s', attempt); END IF;
  END LOOP;
  PERFORM set_config('myctx.user_id', mom::text, true);
  BEGIN
    PERFORM context.lock_to_edit(hers, 7);
    problems := problems || E'\nlocked at another revision';
  EXCEPTION WHEN check_violation THEN NULL;
  END;

  -- An assistant limited to one document adds nothing by itself, but can attach a file to that one. The file
  -- joins its selection.
  RESET ROLE;
  UPDATE context.agents SET selected_only = true WHERE agent_id = aid;
  INSERT INTO context.agent_records VALUES (mom, aid, doc);
  PERFORM set_config('myctx.user_id', mom::text, true), set_config('myctx.scopes', every, true), set_config('myctx.agent_id', aid, true);
  SET LOCAL ROLE myctx_request;
  attached := pg_temp.file(doc, 'ticket.txt', 'text/plain', sha);
  IF NOT context.may_change(attached) OR (SELECT count(*) FROM context.records) <> 2 THEN
    problems := problems || E'\na limited assistant lost the file that it attached';
  END IF;
  FOREACH got IN ARRAY ARRAY[
    format('SELECT context.add_record(''document'', ''w_mom'', ''New'')'),
    format('SELECT context.add_record(''file'', ''w_mom'', ''New'', p_mime => ''text/plain'', p_checksum => %L)', sha),
    format('SELECT context.add_record(''file'', ''w_mom'', ''New'', p_mime => ''text/plain'', p_checksum => %L, p_attach_to => %L)', sha, hers),
    format('SELECT context.add_record(''file'', ''w_home'', ''New'', p_mime => ''text/plain'', p_checksum => %L, p_attach_to => %L)', sha, doc),
    format('SELECT context.add_record(''document'', ''w_mom'', ''New'', p_attach_to => %L)', doc)
  ] LOOP
    BEGIN
      EXECUTE got;
      problems := problems || E'\na limited assistant could ' || got;
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
  END LOOP;

  -- An assistant that may not add anything hears so, because there is no record yet that it could ask for.
  FOR attempt IN SELECT * FROM (VALUES
    (true, 'edit', 'assistant_cannot_add'), (false, 'read', 'assistant_cannot_add'), (false, 'edit', 'added')
  ) c (limited, level, expected) LOOP
    RESET ROLE;
    UPDATE context.agents SET selected_only = attempt.limited, level = attempt.level WHERE agent_id = aid;
    SET LOCAL ROLE myctx_request;
    BEGIN
      PERFORM context.add_record('document', 'w_mom', 'New');
      RAISE EXCEPTION USING ERRCODE = 'UNDO0', DETAIL = 'added';
    EXCEPTION WHEN insufficient_privilege OR SQLSTATE 'UNDO0' THEN GET STACKED DIAGNOSTICS got = PG_EXCEPTION_DETAIL;
    END;
    IF got <> attempt.expected THEN problems := problems || format(E'\nadd by an assistant %s: %s', attempt, got); END IF;
  END LOOP;

  -- A change of tags or dates makes a version and keeps the chunks. A new text drops them.
  RESET ROLE;
  PERFORM set_config('myctx.agent_id', '', true), set_config('myctx.scopes', 'console:full', true);
  before := pg_temp.current_version(doc);
  INSERT INTO context.record_chunks (version_id, record_id, model, extractor, page_no, chunk_no, start_char, end_char, embedding)
    VALUES (before, doc, 'compatible/v1/2/m', 0, 0, 0, 0, 4, ARRAY[1,0]::real[]);
  SET LOCAL ROLE myctx_request;
  PERFORM pg_temp.save(doc, p_tags => ARRAY['travel']), pg_temp.save(doc, p_ends => '2027-01-01');
  RESET ROLE;
  IF (SELECT count(*) FROM context.record_chunks WHERE version_id = pg_temp.current_version(doc)) <> 1
     OR (SELECT count(*) FROM context.record_versions WHERE record_id = doc) <> 3 THEN
    problems := problems || E'\na change of tags and dates lost the chunks or made no version';
  END IF;
  SET LOCAL ROLE myctx_request;
  -- A prefix makes no version, and counts like every change.
  IF pg_temp.save(doc, p_prefix => 'Travel') <> 4 OR (SELECT count(*) FROM context.record_versions WHERE record_id = doc) <> 3 THEN
    problems := problems || E'\nwrong revision or version after a new prefix';
  END IF;
  PERFORM pg_temp.save(doc, p_body => 'other');
  RESET ROLE;
  IF EXISTS (SELECT FROM context.record_chunks) THEN problems := problems || E'\nchunks of an old text stayed'; END IF;
  SET LOCAL ROLE myctx_request;

  -- New documents take the spelling that the space already has, for each part. Others cannot be told apart.
  PERFORM pg_temp.save(hers, p_prefix => 'Travel/2026/Rome');
  FOR attempt IN SELECT * FROM (VALUES
    ('travel', 'Travel'), ('TRAVEL/2026', 'Travel/2026'), ('travel/2027', 'Travel/2027'), ('travels', 'travels'),
    ('travel/2026/rome/hotel', 'Travel/2026/Rome/hotel'), ('trav%', 'trav%'), ('', '')
  ) c (given, expected) LOOP
    before := context.add_record('document', 'w_mom', 'P', p_prefix => attempt.given);
    SELECT prefix INTO got FROM context.records WHERE id = before;
    IF got IS DISTINCT FROM attempt.expected THEN problems := problems || format(E'\nprefix %s became %s', attempt.given, got); END IF;
  END LOOP;
  -- A record can change the spelling of its own prefix.
  SELECT id INTO STRICT before FROM context.records WHERE prefix = 'travels';
  PERFORM pg_temp.save(before, p_prefix => 'Travels');
  IF NOT EXISTS (SELECT FROM context.records WHERE prefix = 'Travels') THEN problems := problems || E'\nthe only record kept its old spelling'; END IF;
  -- In another space it stays as written, and a spelling that the caller cannot find tells nothing.
  before := context.add_record('document', 'w_home', 'Private', p_prefix => 'Secret Plans');
  RESET ROLE;
  UPDATE context.records SET deleted_at = now(), purge_at = now() + interval '1 day' WHERE id = before;
  PERFORM set_config('myctx.user_id', dad::text, true);
  SET LOCAL ROLE myctx_request;
  PERFORM context.add_record('document', 'w_home', 'P', p_prefix => 'secret plans'), context.add_record('document', 'w_dad', 'P', p_prefix => 'travel');
  SELECT string_agg(prefix, ',' ORDER BY prefix) INTO got FROM context.records WHERE title = 'P';
  IF got IS DISTINCT FROM 'secret plans,travel' THEN problems := problems || E'\nprefixes of others: ' || got; END IF;

  -- One active record has an import key. A second one gives NULL, so that the caller can look for the first.
  RESET ROLE;
  INSERT INTO ingest.connected_accounts (id, owner_user_id, name, kind, config, login) VALUES
    ('00000000-0000-7000-8000-0000000000aa', dad, 'Mail', 'imap', '{}', pg_temp.seal(''));
  SET LOCAL ROLE myctx_request;
  got := 'email:000000000000700080000000000000aa:1';
  before := context.add_record('document', 'w_dad', 'Mail', p_key => got);
  IF before IS NULL OR context.add_record('document', 'w_dad', 'Mail', p_key => got) IS NOT NULL THEN
    problems := problems || E'\nan import key was used twice, or not at all';
  END IF;
  UPDATE context.records SET archived_at = now() WHERE id = before;
  -- Nobody can change the time.
  UPDATE context.records SET archived_at = 'infinity' WHERE id = before;
  IF (SELECT (archived_at BETWEEN now() AND clock_timestamp()) AND revision = 2 FROM context.records WHERE id = before) IS NOT TRUE THEN
    problems := problems || E'\nthe time of archiving was changed';
  END IF;
  -- It keeps its key, for a new record in any space and for another one of the same person.
  FOREACH way IN ARRAY ARRAY[
    format('SELECT context.add_record(''document'', ''w_dad'', ''Mail'', p_key => %L)', got),
    format('SELECT context.add_record(''document'', ''w_home'', ''Mail'', p_key => %L)', got),
    format('UPDATE context.records SET external_key = %L WHERE title = ''P'' AND space = ''w_dad''', got)
  ] LOOP
    BEGIN
      EXECUTE way;
      problems := problems || E'\ntook the import key of an archived record: ' || way;
    EXCEPTION WHEN unique_violation THEN NULL;
    END;
  END LOOP;
  IF problems <> '' THEN RAISE EXCEPTION 'FAIL:%', problems; END IF;
END $$;
ROLLBACK;

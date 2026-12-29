-- A file is attached to a document by a link. That needs the right to change the document and to find the file,
-- and gives nobody access to the file.
BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/blob.sql
INSERT INTO context.users (username) VALUES ('at_mom'), ('at_dad'), ('at_lee');

DO $$
DECLARE
  mom uuid := context.resolve_user_id('at_mom');
  dad uuid := context.resolve_user_id('at_dad');
  lee uuid := context.resolve_user_id('at_lee');
  aid text := repeat('a', 64);
  every text := 'context:read,context:write,vault:read,vault:write';
  sha text := pg_temp.blob('scan');
  doc uuid;
  locked uuid;
  other uuid;
  scan uuid;
  secret uuid;
  attempt record;
  got text;
  problems text := '';
BEGIN
  INSERT INTO context.agents (user_id, agent_id, issuer, subject, client_id, default_name)
    VALUES (mom, aid, 'https://id.example.com', 'mom', 'known', 'Helper');
  PERFORM set_config('myctx.scopes', 'console:full', true), set_config('myctx.user_id', mom::text, true);
  SET LOCAL ROLE myctx_user;
  doc := context.add_record('document', 'at_mom', 'Passport');
  locked := context.add_record('document', 'at_mom', 'Bank', p_sensitive => true, p_sealed => pg_temp.seal(''));
  other := context.add_record('document', 'at_mom', 'Visa');
  scan := context.add_record('file', 'at_mom', 'front.pdf', p_mime => 'application/pdf', p_checksum => sha);
  secret := context.add_record('file', 'at_mom', 'pin.txt', p_mime => 'text/plain', p_checksum => sha, p_sensitive => true, p_sealed => pg_temp.seal(''));
  INSERT INTO context.record_members (record_id, user_id, role) VALUES (doc, dad, 'read'), (doc, lee, 'write');

  -- Mom attaches one file twice. Dad sees one of the documents and learns nothing about the file.
  INSERT INTO context.record_links (from_id, to_id, relation) VALUES (doc, scan, 'attachment'), (other, scan, 'attachment');
  PERFORM set_config('myctx.user_id', dad::text, true);
  IF EXISTS (SELECT FROM context.record_links) OR EXISTS (SELECT FROM context.records WHERE id <> doc)
     OR EXISTS (SELECT FROM context.audit_log WHERE table_name = 'context.record_links') THEN
    RAISE EXCEPTION 'FAIL: a reader of the document learned about the file';
  END IF;
  -- When she shares it with him, he sees the link on the document that he has, and not the other one.
  PERFORM set_config('myctx.user_id', mom::text, true);
  INSERT INTO context.record_members (record_id, user_id, role) VALUES (scan, dad, 'read');
  PERFORM set_config('myctx.user_id', dad::text, true);
  IF ARRAY(SELECT from_id FROM context.record_links) <> ARRAY[doc] THEN RAISE EXCEPTION 'FAIL: wrong links after sharing'; END IF;
  -- He sees how long it is attached, but not who did it before he could see the file.
  IF EXISTS (SELECT FROM context.audit_log WHERE table_name = 'context.record_links') THEN
    RAISE EXCEPTION 'FAIL: the log tells what happened before the share';
  END IF;

  -- Lee attaches his own file to her document. Mom does not see it.
  PERFORM set_config('myctx.user_id', lee::text, true);
  PERFORM context.add_record('file', 'at_lee', 'back.pdf', p_mime => 'application/pdf', p_checksum => sha, p_attach_to => doc);
  IF (SELECT count(*) FROM context.record_links WHERE from_id = doc) <> 1 THEN RAISE EXCEPTION 'FAIL: Lee cannot see his file'; END IF;
  PERFORM set_config('myctx.user_id', mom::text, true);
  IF ARRAY(SELECT to_id FROM context.record_links WHERE from_id = doc) <> ARRAY[scan] THEN
    RAISE EXCEPTION 'FAIL: attaching gave access to a file';
  END IF;
  -- Neither an archived file nor an archived document takes part. A file already on the document stays there.
  FOR attempt IN SELECT * FROM (VALUES (doc, scan), (scan, doc)) x (archived, active) LOOP
    UPDATE context.records SET archived_at = now() WHERE id = attempt.archived;
    BEGIN
      DELETE FROM context.record_links WHERE from_id = doc AND to_id = scan;
      INSERT INTO context.record_links (from_id, to_id, relation) VALUES (doc, scan, 'attachment');
      problems := problems || format(E'\nattached with %s archived', attempt.archived);
      RAISE EXCEPTION USING ERRCODE = 'UNDO0';
    EXCEPTION
      WHEN SQLSTATE 'UNDO0' THEN NULL;
      WHEN check_violation THEN
        GET STACKED DIAGNOSTICS got = PG_EXCEPTION_DETAIL;
        IF got <> 'record_archived' THEN problems := problems || format(E'\nwrong reason: %s', got); END IF;
    END;
    UPDATE context.records SET archived_at = NULL WHERE id = attempt.archived;
  END LOOP;
  -- Checking all records at once gives the same links and shares as checking each row.
  FOR attempt IN SELECT * FROM unnest(ARRAY[mom, dad, lee]) p (person), unnest(ARRAY['console:full', 'context:read', 'vault:read']) s (scopes) LOOP
    PERFORM set_config('myctx.user_id', attempt.person::text, true), set_config('myctx.scopes', attempt.scopes, true),
      set_config('myctx.keyword_search', 'on', true);
    SELECT string_agg(x::text, ' ' ORDER BY x::text) INTO got
      FROM (SELECT l::text FROM context.record_links l UNION ALL SELECT c::text FROM context.record_circles c) x;
    PERFORM set_config('myctx.keyword_search', '', true);
    IF got IS DISTINCT FROM (SELECT string_agg(x::text, ' ' ORDER BY x::text)
      FROM (SELECT l::text FROM context.record_links l UNION ALL SELECT c::text FROM context.record_circles c) x) THEN
      problems := problems || format(E'\n%s: another answer for all records at once', attempt);
    END IF;
  END LOOP;

  RESET ROLE;
  FOR attempt IN SELECT * FROM (VALUES
    -- who, scopes, assistant, its level, from, to, the result
    ('the console', 'console:full', NULL, 'edit', other, secret, 'ok'),
    ('a token without files', 'context:read,context:write,vault:read', NULL, 'edit', other, secret, '42501'),
    ('a token without documents', 'context:read,vault:read,vault:write', NULL, 'edit', other, secret, '42501'),
    ('an assistant', every, aid, 'edit', other, secret, 'ok'),
    ('one with the level Read', every, aid, 'read', other, secret, '42501'),
    ('one for a sensitive document', every, aid, 'edit', locked, scan, '42501'),
    ('a hidden file', 'console:full', NULL, 'edit', other, (SELECT id FROM context.records WHERE title = 'back.pdf'), '42501'),
    ('no such file', 'console:full', NULL, 'edit', other, uuidv7(), '42501'),
    ('a document to a document', 'console:full', NULL, 'edit', doc, other, '23514'),
    ('a file to a file', 'console:full', NULL, 'edit', scan, secret, '23514'),
    ('a document to a file', 'console:full', NULL, 'edit', scan, doc, '23514')
  ) a (who, scopes, agent, level, from_id, to_id, expected) LOOP
    UPDATE context.agents SET level = attempt.level;
    PERFORM set_config('myctx.user_id', mom::text, true), set_config('myctx.scopes', attempt.scopes, true),
      set_config('myctx.agent_id', attempt.agent, true);
    got := 'ok';
    BEGIN
      SET LOCAL ROLE myctx_user;
      INSERT INTO context.record_links (from_id, to_id, relation) VALUES (attempt.from_id, attempt.to_id, 'attachment');
    EXCEPTION WHEN insufficient_privilege OR check_violation THEN got := SQLSTATE;
    END;
    RESET ROLE;
    IF got <> attempt.expected THEN problems := problems || format(E'\nattach, %s: %s', attempt.who, got); END IF;
    -- Whoever cannot attach cannot detach either. Only a person detaches a sensitive file.
    IF attempt.expected <> '23514' AND EXISTS (SELECT FROM context.records WHERE id = attempt.to_id) THEN
      INSERT INTO context.record_links (from_id, to_id, relation) VALUES (attempt.from_id, attempt.to_id, 'attachment')
        ON CONFLICT DO NOTHING;
      BEGIN
        SET LOCAL ROLE myctx_user;
        DELETE FROM context.record_links WHERE from_id = attempt.from_id AND to_id = attempt.to_id;
        got := CASE WHEN FOUND THEN 'ok' ELSE 'none' END;
      EXCEPTION WHEN insufficient_privilege THEN
        GET STACKED DIAGNOSTICS got = PG_EXCEPTION_DETAIL;
      END;
      IF got <> (CASE WHEN attempt.expected <> 'ok' THEN 'none' WHEN attempt.agent IS NULL THEN 'ok' ELSE 'person_required' END) THEN
        problems := problems || format(E'\ndetach, %s: %s', attempt.who, got);
      END IF;
      RESET ROLE;
      PERFORM set_config('myctx.agent_id', '', true);
      DELETE FROM context.record_links WHERE from_id = attempt.from_id AND to_id = attempt.to_id;
    END IF;
  END LOOP;

  -- With an approval to edit, an assistant attaches to a sensitive document. With one to read it does not.
  PERFORM set_config('myctx.scopes', every, true), set_config('myctx.agent_id', aid, true);
  FOREACH got IN ARRAY ARRAY['read', 'edit'] LOOP
    DELETE FROM context.record_grants;
    INSERT INTO context.record_grants (user_id, record_id, agent_id, asked, level, granted_at) VALUES (mom, locked, aid, got, got, now());
    BEGIN
      SET LOCAL ROLE myctx_user;
      INSERT INTO context.record_links (from_id, to_id, relation) VALUES (locked, scan, 'attachment');
      IF got = 'read' THEN problems := problems || E'\nan approval to read was enough to attach'; END IF;
      -- It detaches an ordinary file again.
      DELETE FROM context.record_links WHERE from_id = locked AND to_id = scan;
      IF NOT FOUND THEN problems := problems || E'\ncould not detach an ordinary file'; END IF;
    EXCEPTION WHEN insufficient_privilege THEN
      IF got = 'edit' THEN problems := problems || E'\nan approval to edit was not enough to attach'; END IF;
    END;
    RESET ROLE;
  END LOOP;

  -- Other links between a document and a file are allowed. An archived record stays as it is.
  PERFORM set_config('myctx.scopes', 'console:full', true), set_config('myctx.agent_id', '', true);
  SET LOCAL ROLE myctx_user;
  INSERT INTO context.record_links (from_id, to_id, relation) VALUES (secret, doc, 'evidence_for');
  UPDATE context.records SET archived_at = now() WHERE id = other;
  BEGIN
    INSERT INTO context.record_links (from_id, to_id, relation) VALUES (other, secret, 'attachment');
    problems := problems || E'\na file was attached to an archived document';
  EXCEPTION WHEN check_violation THEN NULL;
  END;
  -- A record in use can link to it, and end that link.
  INSERT INTO context.record_links (from_id, to_id, relation) VALUES (doc, other, 'related');
  DELETE FROM context.record_links WHERE from_id = doc AND to_id = other;
  IF NOT FOUND THEN problems := problems || E'\na link to an archived document stayed'; END IF;
  -- Its own links wait for a restore.
  UPDATE context.records SET archived_at = now() WHERE id = secret;
  FOREACH got IN ARRAY ARRAY[
    format('INSERT INTO context.record_links (from_id, to_id, relation) VALUES (%L, %L, ''related'')', secret, doc),
    format('UPDATE context.record_links SET note = ''x'' WHERE from_id = %L', secret),
    format('DELETE FROM context.record_links WHERE from_id = %L', secret)
  ] LOOP
    BEGIN
      EXECUTE got;
      problems := problems || E'\nchanged a link of an archived record: ' || got;
    EXCEPTION WHEN check_violation THEN NULL;
    END;
  END LOOP;
  IF problems <> '' THEN RAISE EXCEPTION 'FAIL:%', problems; END IF;
END $$;
ROLLBACK;

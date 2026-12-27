-- What a person, the server and an assistant find, read, change and share. The tables must give the same answer
-- as the functions, for one record and for all at once.
BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/blob.sql

INSERT INTO context.users (username) VALUES ('l_mom'), ('l_dad'), ('l_lee');

-- d is an ordinary document and f a file. D and F are the same but sensitive, so there are no words, pages and
-- vectors of their texts for anybody.
CREATE TEMP TABLE made (letter text PRIMARY KEY, id uuid) ON COMMIT DROP;
GRANT SELECT, INSERT ON made TO myctx_user;

-- One letter for each thing the caller may do with each record, after a check of the tables.
CREATE FUNCTION pg_temp.answers() RETURNS text LANGUAGE plpgsql AS $$
DECLARE
  m record;
  form text;
  result text := '';
  found boolean;
  reads boolean;
BEGIN
  FOR m IN SELECT * FROM made ORDER BY letter COLLATE "C" DESC LOOP
    found := context.my_record_access(m.id) >= 1;
    reads := context.may_read(m.id);
    FOREACH form IN ARRAY ARRAY['', 'on'] LOOP
      PERFORM set_config('myctx.keyword_search', form, true);
      IF found IS DISTINCT FROM EXISTS (SELECT FROM context.records WHERE id = m.id)
        OR found IS DISTINCT FROM EXISTS (SELECT FROM context.record_titles WHERE record_id = m.id)
        OR reads IS DISTINCT FROM EXISTS (SELECT FROM context.record_texts WHERE record_id = m.id)
        OR reads IS DISTINCT FROM EXISTS (SELECT FROM context.record_words WHERE record_id = m.id)
        OR reads IS DISTINCT FROM ((SELECT count(*) FROM context.record_versions WHERE record_id = m.id) = 2)
        OR reads IS DISTINCT FROM EXISTS (SELECT FROM context.record_versions WHERE record_id = m.id)
        OR (reads AND m.letter IN ('d', 'f')) IS DISTINCT FROM EXISTS (SELECT FROM context.record_chunks WHERE record_id = m.id)
        OR reads IS DISTINCT FROM EXISTS (SELECT FROM context.audit_log WHERE record_id = m.id)
        OR (reads AND m.letter IN ('d', 'f')) IS DISTINCT FROM EXISTS (SELECT FROM context.preview_passages WHERE record_id = m.id)
        OR lower(m.letter) = 'f' AND (
          (reads AND m.letter = 'f') IS DISTINCT FROM EXISTS (SELECT FROM context.record_pages WHERE record_id = m.id)
          OR reads IS DISTINCT FROM EXISTS (SELECT FROM context.blobs WHERE sha256 = encode(sha256(m.letter::bytea), 'hex')))
      THEN
        RAISE EXCEPTION 'FAIL: the tables and functions differ for % with myctx.keyword_search=%', m.letter, form;
      END IF;
    END LOOP;
    PERFORM set_config('myctx.keyword_search', '', true);
    result := result || ' ' || m.letter || ':' || CASE WHEN found THEN 'find' ELSE '' END || CASE WHEN reads THEN ' read' ELSE '' END
      || CASE WHEN context.may_change(m.id) THEN ' change' ELSE '' END || CASE WHEN context.may_share(m.id) THEN ' share' ELSE '' END;
  END LOOP;
  RETURN btrim(result);
END $$;

DO $$
DECLARE
  mom uuid := context.resolve_user_id('l_mom');
  dad uuid := context.resolve_user_id('l_dad');
  lee uuid := context.resolve_user_id('l_lee');
  long text := repeat('The tent is in the shed. ', 300);
  every text := 'context:read,context:write,vault:read,vault:write,sharing:write';
  aid text := repeat('a', 64);
  id uuid;
  item record;
  got text;
  problems text := '';
BEGIN
  INSERT INTO context.embedding_users (user_id, include_files) VALUES (mom, true), (dad, true);
  PERFORM set_config('myctx.user_id', mom::text, true), set_config('myctx.scopes', 'console:full', true);
  SET LOCAL ROLE myctx_user;
  INSERT INTO context.circles (name) VALUES ('l_home');
  INSERT INTO context.circle_members (circle, user_id, role) VALUES ('l_home', dad, 'read');
  RESET ROLE;
  INSERT INTO context.embedding_circles (circle, include_files) VALUES ('l_home', true);
  SET LOCAL ROLE myctx_user;
  FOR item IN SELECT * FROM (VALUES ('d', false), ('D', true)) x (letter, sensitive) LOOP
    id := context.add_record('document', 'l_home', 'Plan ' || item.letter, CASE WHEN item.sensitive THEN '' ELSE long END,
      p_sensitive => item.sensitive, p_sealed => CASE WHEN item.sensitive THEN pg_temp.seal(long) END);
    PERFORM pg_temp.save(id, p_body => long || 'Second.');
    INSERT INTO made VALUES (item.letter, id);
  END LOOP;
  FOR item IN SELECT * FROM (VALUES ('f', false), ('F', true)) x (letter, sensitive) LOOP
    id := context.add_record('file', 'l_home', item.letter || '.txt', CASE WHEN item.sensitive THEN '' ELSE long END,
      p_sensitive => item.sensitive, p_sealed => CASE WHEN item.sensitive THEN pg_temp.seal(long) END,
      p_mime => 'text/plain', p_checksum => pg_temp.blob(('first ' || item.letter)::bytea));
    PERFORM pg_temp.replace_file(id, 'text/plain', pg_temp.blob(item.letter::bytea));
    IF NOT item.sensitive THEN PERFORM pg_temp.page(id, 1, 'Tent'); END IF;
    INSERT INTO made VALUES (item.letter, id);
  END LOOP;
  RESET ROLE;
  -- This stores nothing for a sensitive record.
  INSERT INTO context.embedding_models (name, model, dimensions, trusted_local, state) VALUES ('default', 'compatible/v1/2/m', 2, true, 'active');
  INSERT INTO context.record_chunks (version_id, record_id, model, extractor, page_no, chunk_no, start_char, end_char, embedding)
    SELECT v.id, v.record_id, 'compatible/v1/2/m', 0, 0, 0, 0, 4, ARRAY[1,0]::real[]
    FROM made m JOIN context.record_versions v ON v.record_id = m.id AND v.replaced_at IS NULL;
  INSERT INTO context.agents (user_id, agent_id, default_name) VALUES (mom, aid, 'Helper');
  SET LOCAL ROLE myctx_user;

  FOR item IN SELECT * FROM (VALUES
    -- The person in the console, the server without an assistant, and someone without a role or with a lower one.
    (mom, NULL, 'console:full', NULL, NULL, 'f:find read change share d:find read change share F:find read change share D:find read change share'),
    (mom, NULL, 'context:read,vault:read', NULL, NULL, 'f:find read d:find read F:find read D:find read'),
    (dad, NULL, 'console:full', NULL, NULL, 'f:find read share d:find read share F:find read share D:find read share'),
    (lee, NULL, 'console:full', NULL, NULL, 'f: d: F: D:'),
    -- The level of an assistant limits it by kind. Sensitive records only show that they exist.
    (mom, aid, every, 'edit', 'edit', 'f:find read change share d:find read change share F:find D:find'),
    (mom, aid, every, 'read', 'read', 'f:find read d:find read F:find D:find'),
    (mom, aid, every, 'find', 'find', 'f:find d:find F:find D:find'),
    (mom, aid, every, 'edit', 'find', 'f:find d:find read change share F:find D:find'),
    (mom, aid, every, 'find', 'edit', 'f:find read change share d:find F:find D:find'),
    -- Its sign-in limits it too. A token for files finds no documents, one for documents finds files.
    (mom, aid, 'context:read,context:write', 'edit', 'edit', 'f:find d:find read change F:find D:find'),
    (mom, aid, 'context:read', 'edit', 'edit', 'f:find d:find read F:find D:find'),
    (mom, aid, 'vault:read', 'edit', 'edit', 'f:find read d: F:find D:'),
    (mom, aid, 'vault:read,vault:write', 'edit', 'edit', 'f:find read change d: F:find D:'),
    (mom, aid, 'sharing:write', 'edit', 'edit', 'f: d: F: D:'),
    (mom, aid, '', 'edit', 'edit', 'f: d: F: D:'),
    -- An assistant is never the console, and an unknown one gets nothing.
    (mom, aid, 'console:full', 'edit', 'edit', 'f:find read change share d:find read change share F:find D:find'),
    (mom, repeat('b', 64), every, 'edit', 'edit', 'f: d: F: D:')
  ) c (person, agent, scopes, documents, files, expected) LOOP
    RESET ROLE;
    IF item.documents IS NOT NULL THEN
      UPDATE context.agents SET documents_level = item.documents, files_level = item.files;
    END IF;
    PERFORM set_config('myctx.user_id', item.person::text, true), set_config('myctx.agent_id', item.agent, true),
      set_config('myctx.scopes', item.scopes, true);
    SET LOCAL ROLE myctx_user;
    got := pg_temp.answers();
    IF got IS DISTINCT FROM item.expected THEN
      problems := problems || format(E'\n%s, levels %s/%s, assistant %s\n  expected %s\n  got      %s',
        item.scopes, item.documents, item.files, left(item.agent, 3), item.expected, got);
    END IF;
  END LOOP;

  -- An assistant with a selection. The set form has a plan for it of its own.
  RESET ROLE;
  UPDATE context.agents SET documents_level = 'edit', files_level = 'edit', selected_only = true;
  INSERT INTO context.agent_records SELECT mom, aid, m.id FROM made m WHERE letter IN ('d', 'F');
  PERFORM set_config('myctx.agent_id', aid, true), set_config('myctx.scopes', every, true), set_config('myctx.user_id', mom::text, true);
  SET LOCAL ROLE myctx_user;
  got := pg_temp.answers();
  IF got <> 'f: d:find read change F:find D:' THEN problems := problems || E'\nselected records: ' || got; END IF;
  RESET ROLE;
  DELETE FROM context.agent_records;
  INSERT INTO context.agent_circles VALUES (mom, aid, 'l_home');
  SET LOCAL ROLE myctx_user;
  got := pg_temp.answers();
  IF got <> 'f:find read change d:find read change F:find D:find' THEN problems := problems || E'\nselected circle: ' || got; END IF;

  -- A record in the trash is gone for everyone. Only its owner in the console reaches it, until the last day.
  RESET ROLE;
  UPDATE context.records SET deleted_at = now(), purge_at = now() + interval '1 day' WHERE records.id IN (SELECT m.id FROM made m);
  SET LOCAL ROLE myctx_user;
  FOR item IN SELECT * FROM (VALUES (mom, NULL, 'console:full', true), (dad, NULL, 'console:full', false), (mom, aid, 'console:full', false),
    (mom, NULL, 'context:read,vault:read', false)) c (person, agent, scopes, trash) LOOP
    PERFORM set_config('myctx.user_id', item.person::text, true), set_config('myctx.agent_id', item.agent, true),
      set_config('myctx.scopes', item.scopes, true);
    got := pg_temp.answers();
    IF got <> 'f: d: F: D:' OR item.trash IS DISTINCT FROM (SELECT bool_and(context.may_see_trash(m.id)) FROM made m) THEN
      problems := problems || format(E'\nin the trash, %s: %s', item, got);
    END IF;
  END LOOP;
  RESET ROLE;
  UPDATE context.records SET deleted_at = now() - interval '2 days', purge_at = now() - interval '1 second' WHERE deleted_at IS NOT NULL;
  PERFORM set_config('myctx.agent_id', '', true), set_config('myctx.scopes', 'console:full', true);
  SET LOCAL ROLE myctx_user;
  IF EXISTS (SELECT FROM made m WHERE context.may_see_trash(m.id)) THEN problems := problems || E'\nthe trash is open after the last day'; END IF;

  IF problems <> '' THEN RAISE EXCEPTION 'FAIL:%', problems; END IF;
END $$;
ROLLBACK;

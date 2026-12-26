-- An approval ends with the access or the secret it was given for, and only then.
BEGIN;
\ir ../../helpers/blob.sql
INSERT INTO context.users (username) VALUES ('la_owner'), ('la_reader');

DO $$
DECLARE
  owner_id constant uuid := context.resolve_user_id('la_owner');
  reader_id constant uuid := context.resolve_user_id('la_reader');
  agent constant text := jsonb_build_object('issuer', 'test', 'subject', 'user', 'client_id', 'agent',
    'binding', 'first', 'connection_until', extract(epoch FROM now())::bigint + 600);
  everything constant text := 'both, direct, file, linked';
  direct uuid;
  linked uuid;
  both_ways uuid;
  secret_file uuid;
  doc uuid;
  review jsonb;
  change record;
  remaining text;
  problems text := '';
BEGIN
  PERFORM set_config('myctx.scopes', 'console:full', true);
  PERFORM set_config('myctx.user_id', owner_id::text, true);
  SET LOCAL ROLE myctx_user;
  INSERT INTO context.circles (name) VALUES ('la_circle');
  INSERT INTO context.circle_members (circle, user_id, role) VALUES ('la_circle', reader_id, 'read');
  INSERT INTO context.documents (space, title) VALUES ('la_owner', 'direct') RETURNING id INTO direct;
  INSERT INTO context.documents (space, title) VALUES ('la_owner', 'linked') RETURNING id INTO linked;
  INSERT INTO context.documents (space, title) VALUES ('la_owner', 'both') RETURNING id INTO both_ways;
  INSERT INTO vault.secrets (document_id, data)
    SELECT id, '{"pin":"v1:0000000000000000:a","note":"v1:0000000000000000:b"}' FROM context.documents WHERE space = 'la_owner';
  INSERT INTO vault.files (document_id, filename, mime_type, checksum, is_secret)
    VALUES (direct, 'scan', 'text/plain', pg_temp.blob('x'), true) RETURNING id INTO secret_file;
  INSERT INTO context.document_members (document_id, user_id, role)
    VALUES (direct, reader_id, 'read'), (both_ways, reader_id, 'read');
  INSERT INTO context.document_circles (document_id, circle, access)
    VALUES (linked, 'la_circle', 'read'), (both_ways, 'la_circle', 'read');

  -- The reader lets their agent read the field "pin" of each document, and the file.
  PERFORM set_config('myctx.user_id', reader_id::text, true);
  FOREACH doc IN ARRAY ARRAY[direct, linked, both_ways, NULL] LOOP
    PERFORM set_config('myctx.scopes', 'context:read', true);
    PERFORM set_config('myctx.secret_client', agent, true);
    review := CASE WHEN doc IS NULL THEN vault.request_secret_target(direct, NULL, NULL, secret_file)
      ELSE vault.request_secret_key(doc, 'pin', NULL) END;
    PERFORM set_config('myctx.secret_client', '', true);
    PERFORM set_config('myctx.scopes', 'console:full', true);
    IF NOT vault.decide_secret_request((review->>'review_id')::uuid, 'always') THEN
      RAISE EXCEPTION 'FAIL: the reader could not approve';
    END IF;
  END LOOP;
  PERFORM set_config('myctx.user_id', owner_id::text, true);
  -- Nobody can delete fields with the request role.
  RESET ROLE;

  FOR change IN SELECT * FROM (VALUES
    ('nothing', everything, $q$SELECT$q$),
    ('remove from a document', 'both, linked',
      $q$DELETE FROM context.document_members WHERE document_id = $1 AND user_id = $5$q$),
    ('remove one of two ways to a document', everything,
      $q$DELETE FROM context.document_members WHERE document_id = $3 AND user_id = $5$q$),
    ('unlink a document', 'both, direct, file',
      $q$DELETE FROM context.document_circles WHERE document_id = $2$q$),
    ('remove from a circle', 'both, direct, file',
      $q$DELETE FROM context.circle_members WHERE circle = 'la_circle' AND user_id = $5$q$),
    ('archive a circle', 'both, direct, file',
      $q$UPDATE context.circles SET archived_at = now() WHERE name = 'la_circle'$q$),
    ('change the field', 'both, file, linked',
      $q$UPDATE vault.secrets SET data = data || '{"pin":"v1:0000000000000000:c"}' WHERE document_id = $1$q$),
    ('change another field', everything,
      $q$UPDATE vault.secrets SET data = data || '{"note":"v1:0000000000000000:c"}' WHERE document_id = $1$q$),
    ('delete the fields', 'both, file, linked', $q$DELETE FROM vault.secrets WHERE document_id = $1$q$),
    ('delete the file', 'both, direct, linked', $q$DELETE FROM vault.files WHERE id = $4$q$)
  ) t(name, expected, query) LOOP
    BEGIN
      EXECUTE change.query USING direct, linked, both_ways, secret_file, reader_id;
      SELECT string_agg(label, ', ' ORDER BY label) INTO remaining FROM (
        SELECT CASE WHEN a.file_id IS NULL THEN d.title ELSE 'file' END AS label
        FROM vault.secret_approvals AS a JOIN context.documents AS d ON d.id = a.document_id
        WHERE a.user_id = reader_id AND a.decision = 'always') AS approvals;
      -- Undo it, so that every change starts from the same state.
      RAISE EXCEPTION USING ERRCODE = 'UNDO0';
    EXCEPTION WHEN SQLSTATE 'UNDO0' THEN NULL;
    END;
    IF remaining IS DISTINCT FROM change.expected THEN
      problems := problems || format(E'\n%s: %s, expected %s', change.name, coalesce(remaining, 'none'), change.expected);
    END IF;
  END LOOP;
  IF problems <> '' THEN RAISE EXCEPTION 'FAIL: remaining approvals:%', problems; END IF;
END $$;
ROLLBACK;

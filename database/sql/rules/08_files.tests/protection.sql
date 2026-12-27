-- Only an owner in the console can protect a file or remove its protection.
BEGIN;
\ir ../../helpers/blob.sql
\ir ../../helpers/files.sql
INSERT INTO context.users (username) VALUES ('fp_owner'), ('fp_writer'), ('fp_reader');

DO $$
DECLARE
  attempt record;
  doc uuid;
  n integer;
  problems text := '';
BEGIN
  PERFORM set_config('myctx.scopes', 'console:full', true);
  PERFORM set_config('myctx.user_id', context.resolve_user_id('fp_owner')::text, true);
  SET LOCAL ROLE myctx_user;
  INSERT INTO context.documents (space, title) VALUES ('fp_owner', 'Files') RETURNING id INTO doc;
  INSERT INTO context.document_members (document_id, user_id, role) VALUES
    (doc, context.resolve_user_id('fp_writer'), 'write'), (doc, context.resolve_user_id('fp_reader'), 'read');
  PERFORM vault.save_file(doc, 'plain', 'text/plain', pg_temp.blob('x'), false),
    vault.save_file(doc, 'secret', 'text/plain', pg_temp.blob('x'), true);

  FOR attempt IN SELECT * FROM (VALUES
    ('fp_owner', 'console:full', false, 1),
    ('fp_owner', 'console:full', true, 0),
    ('fp_owner', 'vault:read,vault:write', false, 0),
    ('fp_writer', 'console:full', false, 0),
    ('fp_reader', 'console:full', false, 0)
  ) t(person, scopes, archived, expected), (VALUES ('plain'), ('secret')) f(file) LOOP
    BEGIN
      IF attempt.archived THEN UPDATE context.documents SET archived_at = now() WHERE id = doc; END IF;
      PERFORM set_config('myctx.user_id', context.resolve_user_id(attempt.person)::text, true);
      PERFORM set_config('myctx.scopes', attempt.scopes, true);
      UPDATE vault.entries SET is_secret = NOT is_secret
        WHERE id = (SELECT entry_id FROM pg_temp.files WHERE document_id = doc AND filename = attempt.file);
      GET DIAGNOSTICS n = ROW_COUNT;
      -- Undo it, so that everyone starts from the same state.
      RAISE EXCEPTION USING ERRCODE = 'UNDO0';
    EXCEPTION
      WHEN SQLSTATE 'UNDO0' THEN NULL;
      WHEN insufficient_privilege THEN n := 0;
    END;
    IF n <> attempt.expected THEN
      problems := problems || format(E'\n%s: %s files changed, expected %s', attempt, n, attempt.expected);
    END IF;
  END LOOP;
  IF problems <> '' THEN RAISE EXCEPTION 'FAIL: file protection:%', problems; END IF;
END $$;
ROLLBACK;

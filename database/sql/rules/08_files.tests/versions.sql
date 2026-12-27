-- A version of a file never changes. A new one takes its place, and only if it replaces the current one.
BEGIN;
\ir ../../helpers/blob.sql
\ir ../../helpers/field.sql
\ir ../../helpers/files.sql
INSERT INTO context.users (username) VALUES ('v_owner'), ('v_reader'), ('v_stranger');

DO $$
DECLARE
  doc uuid;
  other uuid;
  file uuid;
  latest uuid;
  field uuid;
  attempt record;
  state text;
  problems text := '';
BEGIN
  PERFORM set_config('myctx.user_id', context.resolve_user_id('v_owner')::text, true),
    set_config('myctx.scopes', 'console:full', true);
  SET LOCAL ROLE myctx_user;
  INSERT INTO context.documents (space, title) VALUES ('v_owner', 'Trip') RETURNING id INTO doc;
  INSERT INTO context.documents (space, title) VALUES ('v_owner', 'Other') RETURNING id INTO other;
  INSERT INTO context.document_members (document_id, user_id, role)
    VALUES (doc, context.resolve_user_id('v_reader'), 'read');

  -- The size comes from the contents. More than 4 GiB, and nothing at all.
  PERFORM vault.add_blob(repeat('a', 64), 5368709120, 'store:s/v1/a'), vault.add_blob(repeat('b', 64), 0, 'store:s/v1/b');
  file := vault.save_file(doc, 'plan.mp4', 'video/mp4', repeat('a', 64));
  latest := vault.save_file(doc, 'plan-2.mp4', 'video/mp4', repeat('b', 64), p_replaces => file);
  field := pg_temp.field(doc, 'pin', '1');
  IF (SELECT array_agg((revision, filename, size_bytes, archived_at IS NULL)::text ORDER BY revision) FROM pg_temp.files)
    IS DISTINCT FROM ARRAY['(1,plan.mp4,5368709120,f)', '(2,plan-2.mp4,0,t)'] THEN
    RAISE EXCEPTION 'FAIL: wrong versions';
  END IF;

  FOR attempt IN SELECT * FROM (VALUES
    ('replace an old version', 'v_owner', 'console:full', '23514',
      $q$SELECT vault.save_file($1, 'x', 'text/plain', repeat('b', 64), p_replaces => $3)$q$),
    ('repeat a number', 'v_owner', 'console:full', '23505',
      $q$INSERT INTO vault.file_versions (entry_id, revision, filename, mime_type, checksum)
         SELECT entry_id, 2, 'x', 'text/plain', checksum FROM vault.file_versions WHERE id = $4$q$),
    ('skip a number', 'v_owner', 'console:full', '23505',
      $q$INSERT INTO vault.file_versions (entry_id, revision, filename, mime_type, checksum)
         SELECT entry_id, 4, 'x', 'text/plain', checksum FROM vault.file_versions WHERE id = $4$q$),
    ('replace a file of another document', 'v_owner', 'console:full', '23514',
      $q$SELECT vault.save_file($2, 'x', 'text/plain', repeat('b', 64), p_replaces => $4)$q$),
    ('give a field a file', 'v_owner', 'console:full', '23503',
      $q$INSERT INTO vault.file_versions (entry_id, revision, filename, mime_type, checksum)
         SELECT entry_id, 2, 'x', 'text/plain', repeat('b', 64) FROM vault.field_versions WHERE id = $5$q$),
    ('use missing contents', 'v_owner', 'console:full', '23503',
      $q$SELECT vault.save_file($1, 'x', 'text/plain', repeat('c', 64))$q$),
    ('change a name', 'v_owner', 'console:full', '42501', $q$UPDATE vault.file_versions SET filename = 'x'$q$),
    ('change the contents', 'v_owner', 'console:full', '42501',
      $q$UPDATE vault.file_versions SET checksum = repeat('b', 64)$q$),
    ('bring an old version back', 'v_owner', 'console:full', '42501',
      $q$UPDATE vault.file_versions SET replaced_at = NULL$q$),
    ('move a version', 'v_owner', 'console:full', '42501', $q$UPDATE vault.file_versions SET entry_id = uuidv7()$q$),
    ('delete a version', 'v_owner', 'console:full', '42501', $q$DELETE FROM vault.file_versions$q$),
    ('replace as a reader', 'v_reader', 'console:full', '42501',
      $q$SELECT vault.save_file($1, 'x', 'text/plain', repeat('b', 64), p_replaces => $4)$q$),
    ('add as a reader', 'v_reader', 'console:full', '42501',
      $q$SELECT vault.save_file($1, 'x', 'text/plain', repeat('b', 64))$q$),
    ('replace as a stranger', 'v_stranger', 'console:full', '23514',
      $q$SELECT vault.save_file($1, 'x', 'text/plain', repeat('b', 64), p_replaces => $4)$q$),
    ('replace without the scope', 'v_owner', 'vault:read', '42501',
      $q$SELECT vault.save_file($1, 'x', 'text/plain', repeat('b', 64), p_replaces => $4)$q$),
    ('replace the current version', 'v_owner', 'vault:read,vault:write', 'none',
      $q$SELECT vault.save_file($1, 'x', 'text/plain', repeat('b', 64), p_replaces => $4)$q$),
    ('replace a removed file', 'v_owner', 'console:full', '23514',
      $q$WITH gone AS (UPDATE vault.entries SET archived_at = now() WHERE kind = 'file' RETURNING id) SELECT FROM gone$q$)
  ) t(name, person, scopes, expected, query) LOOP
    state := 'none';
    BEGIN
      PERFORM set_config('myctx.user_id', context.resolve_user_id(attempt.person)::text, true),
        set_config('myctx.scopes', attempt.scopes, true);
      EXECUTE attempt.query USING doc, other, file, latest, field;
      IF attempt.name = 'replace a removed file' THEN
        PERFORM vault.save_file(doc, 'x', 'text/plain', repeat('b', 64), p_replaces => latest);
      END IF;
      -- Undo it, so that every attempt starts from the same state.
      RAISE EXCEPTION USING ERRCODE = 'UNDO0';
    EXCEPTION
      WHEN SQLSTATE 'UNDO0' THEN NULL;
      WHEN OTHERS THEN state := SQLSTATE;
    END;
    IF state <> attempt.expected THEN
      problems := problems || format(E'\n%s: %s, expected %s', attempt.name, state, attempt.expected);
    END IF;
  END LOOP;
  IF problems <> '' THEN RAISE EXCEPTION 'FAIL: versions:%', problems; END IF;

  -- A reader sees the current version and not what was replaced before they got access.
  RESET ROLE;
  SET LOCAL session_replication_role = replica;
  UPDATE context.document_members SET added_at = clock_timestamp()
    WHERE user_id = context.resolve_user_id('v_reader');
  SET LOCAL session_replication_role = origin;
  SET LOCAL ROLE myctx_user;
  FOR attempt IN SELECT * FROM (VALUES
    ('v_owner', 'console:full', 2), ('v_reader', 'vault:read', 1), ('v_stranger', 'console:full', 0),
    ('v_owner', 'context:read', 0)
  ) t(person, scopes, expected) LOOP
    PERFORM set_config('myctx.user_id', context.resolve_user_id(attempt.person)::text, true),
      set_config('myctx.scopes', attempt.scopes, true);
    IF (SELECT count(*) FROM vault.file_versions) <> attempt.expected THEN
      RAISE EXCEPTION 'FAIL: % with % does not see % versions', attempt.person, attempt.scopes, attempt.expected;
    END IF;
  END LOOP;
END $$;
ROLLBACK;

-- Two people upload the same bytes. They share one copy, and nothing else.
BEGIN;
\ir ../../helpers/files.sql
INSERT INTO context.users (username) VALUES ('s_alice'), ('s_bob'), ('s_carol');
DO $$
DECLARE
  alice uuid := context.resolve_user_id('s_alice');
  bob uuid := context.resolve_user_id('s_bob');
  carol uuid := context.resolve_user_id('s_carol');
  sha text := repeat('a', 64);
  old_uri text := 'store:main/v1/01950a1b-0000-7000-8000-000000000001';
  new_uri text := 'store:main/v1/01950a1b-0000-7000-8000-000000000002';
  alice_doc uuid;
  bob_doc uuid;
  alice_file uuid;
  bob_file uuid;
BEGIN
  SET LOCAL ROLE myctx_user;
  PERFORM set_config('myctx.user_id', alice::text, true), set_config('myctx.scopes', 'console:full', true);
  INSERT INTO context.documents (space, title) VALUES ('s_alice', 'Trip') RETURNING id INTO alice_doc;
  PERFORM vault.add_blob(sha, 10, old_uri);
  IF EXISTS (SELECT FROM vault.blobs) THEN RAISE EXCEPTION 'contents without a file are visible'; END IF;
  alice_file := vault.save_file(alice_doc, 'ticket.pdf', 'application/pdf', sha, true);

  -- Bob uploads the same bytes under another name.
  PERFORM set_config('myctx.user_id', bob::text, true);
  IF EXISTS (SELECT FROM vault.blobs) THEN RAISE EXCEPTION 'Bob found the contents of a private file'; END IF;
  IF vault.has_contents(alice_doc, sha) THEN RAISE EXCEPTION 'Bob learned what a private document holds'; END IF;
  INSERT INTO context.documents (space, title) VALUES ('s_bob', 'Copy') RETURNING id INTO bob_doc;
  PERFORM vault.add_blob(sha, 10, new_uri);
  bob_file := vault.save_file(bob_doc, 'scan.pdf', 'application/pdf', sha);
  IF (SELECT array_agg(uri) FROM vault.blobs) IS DISTINCT FROM ARRAY[new_uri] THEN
    RAISE EXCEPTION 'expected one copy, at the newest address';
  END IF;
  -- The same document can hold the same bytes twice.
  PERFORM vault.save_file(bob_doc, 'again.pdf', 'application/pdf', sha);

  -- What Bob does to his file stays with his file.
  bob_file := vault.save_file(bob_doc, 'renamed.pdf', 'application/pdf', sha, p_description => 'mine', p_replaces => bob_file);
  UPDATE vault.entries SET archived_at = now() WHERE id = (SELECT entry_id FROM vault.file_versions WHERE id = bob_file);
  IF EXISTS (SELECT FROM pg_temp.files WHERE document_id = bob_doc AND (checksum <> sha OR size_bytes <> 10)) THEN
    RAISE EXCEPTION 'an update changed the contents of a file';
  END IF;
  PERFORM set_config('myctx.user_id', alice::text, true);
  IF NOT EXISTS (
    SELECT FROM pg_temp.files f JOIN vault.blobs b ON b.sha256 = f.checksum
    WHERE f.id = alice_file AND f.filename = 'ticket.pdf' AND f.description = '' AND f.is_secret
      AND f.archived_at IS NULL AND b.uri = new_uri
  ) THEN
    RAISE EXCEPTION 'Alice lost her own record of the file';
  END IF;

  -- An assistant cannot read the protected file, but an import must know that it exists.
  PERFORM set_config('myctx.scopes', 'context:read,vault:read,vault:write', true);
  IF EXISTS (SELECT FROM pg_temp.files) OR EXISTS (SELECT FROM vault.blobs) THEN
    RAISE EXCEPTION 'an assistant found a protected file';
  END IF;
  IF NOT vault.has_contents(alice_doc, sha) OR vault.has_contents(alice_doc, repeat('b', 64)) THEN
    RAISE EXCEPTION 'an import cannot tell what is attached';
  END IF;
  PERFORM set_config('myctx.scopes', 'console:full', true);
  UPDATE vault.entries SET archived_at = now() WHERE id = (SELECT entry_id FROM vault.file_versions WHERE id = alice_file);
  PERFORM set_config('myctx.scopes', 'context:read,vault:read,vault:write', true);
  IF NOT vault.has_contents(alice_doc, sha) THEN
    RAISE EXCEPTION 'an import would add an archived protected file again';
  END IF;
  PERFORM set_config('myctx.scopes', 'vault:read', true);
  IF vault.has_contents(alice_doc, sha) THEN RAISE EXCEPTION 'a reader checked for contents'; END IF;
  BEGIN
    PERFORM vault.add_blob(sha, 10, old_uri);
    RAISE EXCEPTION 'a reader replaced contents';
  EXCEPTION WHEN insufficient_privilege THEN NULL; END;

  -- Only add_blob writes contents.
  PERFORM set_config('myctx.user_id', carol::text, true), set_config('myctx.scopes', 'console:full', true);
  BEGIN
    INSERT INTO vault.blobs (sha256, uri) VALUES (repeat('c', 64), 'blob:sha256/' || repeat('c', 64));
    RAISE EXCEPTION 'contents written directly';
  EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  BEGIN
    DELETE FROM vault.blobs;
    RAISE EXCEPTION 'contents deleted';
  EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END;
$$;
ROLLBACK;

-- An old file with an unknown size. Only an administration command can fill it in.
BEGIN;
INSERT INTO context.users (username) VALUES ('size_alice');
INSERT INTO vault.blobs (sha256, uri) VALUES (repeat('d', 64), 'blob:sha256/' || repeat('d', 64));
DO $$
DECLARE
  doc uuid;
  file uuid;
BEGIN
  SET LOCAL ROLE myctx_user;
  PERFORM set_config('myctx.user_id', context.resolve_user_id('size_alice')::text, true),
    set_config('myctx.scopes', 'console:full', true);
  INSERT INTO context.documents (space, title) VALUES ('size_alice', 'Old') RETURNING id INTO doc;
  file := vault.save_file(doc, 'old.pdf', 'application/pdf', repeat('d', 64));
  BEGIN
    UPDATE vault.file_versions SET size_bytes = 5 WHERE id = file;
    RAISE EXCEPTION 'a user set the size of a file';
  EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  RESET ROLE;
  UPDATE vault.file_versions SET size_bytes = 5 WHERE id = file;
  -- Someone who got access after the file was replaced can read this record.
  IF (SELECT array_agg(k ORDER BY k) FROM (SELECT jsonb_object_keys(new_data || old_data) k FROM context.audit_log
        WHERE document_id = doc AND table_name = 'vault.entries' AND action = 'UPDATE') r)
     IS DISTINCT FROM ARRAY['entry_id', 'size_bytes', 'version_id'] THEN
    RAISE EXCEPTION 'the record of a new size repeats the rest of the version';
  END IF;
END;
$$;
ROLLBACK;

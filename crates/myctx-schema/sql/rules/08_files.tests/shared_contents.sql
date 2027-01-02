-- Two people upload the same bytes. They share one copy, and nothing else.
BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/files.sql
\ir ../../helpers/blob.sql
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
  SET LOCAL ROLE myctx_request;
  PERFORM set_config('myctx.user_id', alice::text, true), set_config('myctx.scopes', 'console:full', true);
  alice_doc := context.add_record('document', 's_alice', 'Trip');
  PERFORM context.add_blob(sha, 10, old_uri);
  IF EXISTS (SELECT FROM context.blobs) THEN RAISE EXCEPTION 'contents without a file are visible'; END IF;
  alice_file := pg_temp.file(alice_doc, 'ticket.pdf', 'application/pdf', sha, true);

  -- Bob uploads the same bytes under another name.
  PERFORM set_config('myctx.user_id', bob::text, true);
  IF EXISTS (SELECT FROM context.blobs) THEN RAISE EXCEPTION 'Bob found the contents of a private file'; END IF;
  IF context.has_contents(alice_doc, sha) THEN RAISE EXCEPTION 'Bob learned what a private document holds'; END IF;
  bob_doc := context.add_record('document', 's_bob', 'Copy');
  PERFORM context.add_blob(sha, 10, new_uri);
  bob_file := pg_temp.file(bob_doc, 'scan.pdf', 'application/pdf', sha);
  IF (SELECT array_agg(uri) FROM context.blobs) IS DISTINCT FROM ARRAY[new_uri] THEN
    RAISE EXCEPTION 'expected one copy, at the newest address';
  END IF;
  -- The same document can hold the same bytes twice.
  PERFORM pg_temp.file(bob_doc, 'again.pdf', 'application/pdf', sha);

  -- What Bob does to his file stays with his file.
  PERFORM pg_temp.replace_file(bob_file, 'application/pdf', sha);
  UPDATE context.records SET archived_at = now() WHERE id = bob_file;
  IF EXISTS (SELECT FROM pg_temp.files WHERE document_id = bob_doc AND (checksum <> sha OR size_bytes <> 10)) THEN
    RAISE EXCEPTION 'an update changed the contents of a file';
  END IF;
  PERFORM set_config('myctx.user_id', alice::text, true);
  IF NOT EXISTS (
    SELECT FROM pg_temp.files f JOIN context.blobs b ON b.sha256 = f.checksum
    WHERE f.record_id = alice_file AND f.filename = 'ticket.pdf' AND f.sensitive
      AND f.archived_at IS NULL AND b.uri = new_uri
  ) THEN
    RAISE EXCEPTION 'Alice lost her own record of the file';
  END IF;

  -- Carol can change the document. She learns about the file on it only once she can see it.
  INSERT INTO context.record_members (record_id, user_id, role) VALUES (alice_doc, carol, 'write');
  PERFORM set_config('myctx.user_id', carol::text, true);
  IF context.has_contents(alice_doc, sha) THEN RAISE EXCEPTION 'Carol learned about a hidden file'; END IF;
  PERFORM set_config('myctx.user_id', alice::text, true);
  INSERT INTO context.record_members (record_id, user_id, role) VALUES (alice_file, carol, 'read');
  PERFORM set_config('myctx.user_id', carol::text, true);
  IF NOT context.has_contents(alice_doc, sha) THEN RAISE EXCEPTION 'Carol cannot tell that a file is attached'; END IF;
  PERFORM set_config('myctx.user_id', alice::text, true);

  -- An assistant cannot read the sensitive file, but an import must know that it exists.
  RESET ROLE;
  INSERT INTO context.agents (user_id, agent_id, default_name) VALUES (alice, repeat('a', 64), 'Helper');
  SET LOCAL ROLE myctx_request;
  PERFORM set_config('myctx.agent_id', repeat('a', 64), true), set_config('myctx.scopes', 'context:read,vault:read,vault:write', true);
  IF EXISTS (SELECT FROM pg_temp.files) OR EXISTS (SELECT FROM context.blobs) THEN
    RAISE EXCEPTION 'an assistant read a sensitive file';
  END IF;
  IF NOT context.has_contents(alice_doc, sha) OR context.has_contents(alice_doc, repeat('b', 64)) THEN
    RAISE EXCEPTION 'an import cannot tell what is attached';
  END IF;
  PERFORM set_config('myctx.agent_id', '', true), set_config('myctx.scopes', 'console:full', true);
  UPDATE context.records SET archived_at = now() WHERE id = alice_file;
  PERFORM set_config('myctx.agent_id', repeat('a', 64), true), set_config('myctx.scopes', 'context:read,vault:read,vault:write', true);
  IF NOT context.has_contents(alice_doc, sha) THEN
    RAISE EXCEPTION 'an import would add an archived sensitive file again';
  END IF;
  -- The same for contents that were replaced, and for a file in the trash.
  PERFORM set_config('myctx.agent_id', '', true), set_config('myctx.scopes', 'console:full', true);
  bob_file := pg_temp.file(alice_doc, 'draft.pdf', 'application/pdf', pg_temp.blob('draft'));
  PERFORM pg_temp.replace_file(bob_file, 'application/pdf', pg_temp.blob('final'));
  IF NOT context.has_contents(alice_doc, pg_temp.blob('draft')) THEN
    RAISE EXCEPTION 'an import would add replaced contents again';
  END IF;
  PERFORM context.move_to_trash(bob_file, 2, 30);
  IF NOT context.has_contents(alice_doc, pg_temp.blob('final')) THEN
    RAISE EXCEPTION 'an import would bring back a deleted file';
  END IF;
  PERFORM set_config('myctx.scopes', 'vault:read', true);
  IF context.has_contents(alice_doc, sha) THEN RAISE EXCEPTION 'a reader checked for contents'; END IF;
  BEGIN
    PERFORM context.add_blob(sha, 10, old_uri);
    RAISE EXCEPTION 'a reader replaced contents';
  EXCEPTION WHEN insufficient_privilege THEN NULL; END;

  -- Only add_blob writes contents.
  PERFORM set_config('myctx.agent_id', '', true);
  PERFORM set_config('myctx.user_id', carol::text, true), set_config('myctx.scopes', 'console:full', true);
  BEGIN
    INSERT INTO context.blobs (sha256, uri) VALUES (repeat('c', 64), 'blob:sha256/' || repeat('c', 64));
    RAISE EXCEPTION 'contents written directly';
  EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  BEGIN
    DELETE FROM context.blobs;
    RAISE EXCEPTION 'contents deleted';
  EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END;
$$;
ROLLBACK;

-- An old file with an unknown size. Only an administration command can fill it in.
BEGIN;
\ir ../../helpers/records.sql
INSERT INTO context.users (username) VALUES ('size_alice');
INSERT INTO context.blobs (sha256, uri) VALUES (repeat('d', 64), 'blob:sha256/' || repeat('d', 64));
DO $$
DECLARE
  doc uuid;
  file uuid;
BEGIN
  SET LOCAL ROLE myctx_request;
  PERFORM set_config('myctx.user_id', context.resolve_user_id('size_alice')::text, true),
    set_config('myctx.scopes', 'console:full', true);
  doc := context.add_record('document', 'size_alice', 'Old');
  file := pg_temp.file(doc, 'old.pdf', 'application/pdf', repeat('d', 64));
  BEGIN
    UPDATE context.record_versions SET size_bytes = 5 WHERE record_id = file;
    RAISE EXCEPTION 'a user set the size of a file';
  EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  RESET ROLE;
  UPDATE context.record_versions SET size_bytes = 5 WHERE record_id = file;
END;
$$;
ROLLBACK;

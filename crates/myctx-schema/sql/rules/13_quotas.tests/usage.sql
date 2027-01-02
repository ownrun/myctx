BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/files.sql
\ir ../../helpers/blob.sql
INSERT INTO context.users (username, display_name, enabled)
VALUES ('quota_alice', 'Alice', true), ('quota_bob', 'Bob', true);
INSERT INTO context.embedding_users SELECT id FROM context.users
WHERE username IN ('quota_alice', 'quota_bob');
DO $$
DECLARE
  alice UUID := context.resolve_user_id('quota_alice');
  bob UUID := context.resolve_user_id('quota_bob');
  doc UUID;
  f UUID;
BEGIN
  PERFORM set_config('myctx.scopes','console:full',true);
  PERFORM set_config('myctx.user_id',alice::text,true);
  PERFORM set_config('myctx.quotas','{
    "period":"day",
    "server":{"documents":2,"content_bytes":10,"file_bytes":7,"embedding_bytes":10},
    "per_user":{"documents":1,"content_bytes":6,"file_bytes":3,"embedding_bytes":8},
    "users":{"quota_alice":{"content_bytes":7,"file_bytes":4}}
  }',true);
  SET LOCAL ROLE myctx_request;
  BEGIN
    PERFORM 1 FROM context.quota_usage;
    RAISE EXCEPTION 'Runtime can read other users counters';
  EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  BEGIN
    PERFORM context._quota_charge(alice,'documents',-1);
    RAISE EXCEPTION 'Runtime can modify counters';
  EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  IF (SELECT content_bytes FROM context.upload_budget(true,NULL)) IS DISTINCT FROM 7 THEN
    RAISE EXCEPTION 'Wrong preflight content allowance';
  END IF;
  -- New document and all attachments form one atomic unit. A rejected last
  -- attachment must leave no parent, first attachment, audit or quota rows.
  BEGIN
    doc := context.add_record('document', 'quota_alice', 'tmp');
    PERFORM pg_temp.file(doc, 'a.txt', 'text/plain', pg_temp.blob('abc'));
    PERFORM pg_temp.file(doc, 'b.txt', 'text/plain', pg_temp.blob('de'));
    RAISE EXCEPTION 'Over-limit import succeeded';
  EXCEPTION WHEN SQLSTATE 'LC429' THEN NULL; END;
  RESET ROLE;
  IF EXISTS (SELECT FROM context.records WHERE id = doc)
     OR EXISTS (SELECT FROM pg_temp.files WHERE document_id = doc)
     OR EXISTS (SELECT FROM context.audit_log WHERE record_id = doc)
     OR EXISTS (SELECT FROM context.quota_objects WHERE user_id = alice)
     OR EXISTS (SELECT FROM context.quota_usage WHERE user_id = alice) THEN
    RAISE EXCEPTION 'Partial import survived quota failure';
  END IF;
  SET LOCAL ROLE myctx_request;
  doc := context.add_record('document', 'quota_alice', 'a', '滤芯');
  BEGIN
    PERFORM pg_temp.save(doc, p_body => (SELECT body FROM context.record_texts WHERE record_id = doc) || '!');
    RAISE EXCEPTION 'Exceeded UTF-8 content cap';
  EXCEPTION WHEN SQLSTATE 'LC429' THEN NULL; END;
  -- It is full with one letter and six. More of one and less of the other fits in any order.
  PERFORM pg_temp.save(doc, 'abcd', 'xyz');
  PERFORM pg_temp.save(doc, 'a', '滤芯');
  ASSERT (SELECT content_bytes FROM context.upload_budget(false, doc)) = 7, 'what a full document may use';
  BEGIN
    PERFORM context.add_record('document', 'quota_alice', 'b');
    RAISE EXCEPTION 'Exceeded document cap';
  EXCEPTION WHEN SQLSTATE 'LC429' THEN NULL; END;
  IF (SELECT file_bytes FROM context.upload_budget(false,NULL)) <> 4 THEN RAISE EXCEPTION 'Missing override'; END IF;
  -- A file counts as a record, with its title and text.
  BEGIN
    PERFORM pg_temp.file(doc, 'a.txt', 'text/plain', pg_temp.blob('x'));
    RAISE EXCEPTION 'A file exceeded the document cap';
  EXCEPTION WHEN SQLSTATE 'LC429' THEN NULL; END;
  PERFORM set_config('myctx.quotas','{
    "period":"day",
    "server":{"documents":5,"content_bytes":16,"file_bytes":7,"embedding_bytes":10},
    "per_user":{"documents":3,"content_bytes":6,"file_bytes":3,"embedding_bytes":8},
    "users":{"quota_alice":{"content_bytes":17,"file_bytes":4}}
  }',true);
  f := pg_temp.file(doc, 'a.txt', 'text/plain', pg_temp.blob(decode('61626364','hex')));
  -- Failed replacement must roll back both the archive and the new charge.
  BEGIN
    PERFORM pg_temp.replace_file(f, 'text/plain', pg_temp.blob('x'));
    RAISE EXCEPTION 'Replacement bypassed quota';
  EXCEPTION WHEN SQLSTATE 'LC429' THEN NULL; END;
  IF NOT EXISTS (SELECT FROM pg_temp.files WHERE record_id=f AND archived_at IS NULL) THEN
    RAISE EXCEPTION 'Failed replacement archived original';
  END IF;
  UPDATE context.records SET archived_at = now() WHERE id = f;
  IF (SELECT file_bytes FROM context.upload_budget(false,NULL)) <> 0 THEN RAISE EXCEPTION 'Archive released retained bytes'; END IF;
  BEGIN
    -- The same contents cost each file its full size.
    PERFORM pg_temp.file(doc, 'b.txt', 'text/plain', checksum)
    FROM pg_temp.files WHERE record_id=f;
    RAISE EXCEPTION 'Shared contents exceeded cap';
  EXCEPTION WHEN SQLSTATE 'LC429' THEN NULL; END;
  PERFORM context.reserve_embedding_bytes(7,doc);
  PERFORM context.reserve_embedding_bytes(1,NULL);
  BEGIN
    PERFORM context.reserve_embedding_bytes(1,NULL);
    RAISE EXCEPTION 'Exceeded shared query and indexing budget';
  EXCEPTION WHEN SQLSTATE 'LC429' THEN NULL; END;

  PERFORM set_config('myctx.user_id',bob::text,true);
  BEGIN
    PERFORM context.reserve_embedding_bytes(1,doc);
    RAISE EXCEPTION 'Charged another users private document';
  EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  PERFORM context.reserve_embedding_bytes(2,NULL);
  BEGIN
    PERFORM context.reserve_embedding_bytes(1,NULL);
    RAISE EXCEPTION 'Exceeded server budget';
  EXCEPTION WHEN SQLSTATE 'LC429' THEN NULL; END;
  BEGIN
    PERFORM context.add_record('document', 'quota_bob', 'five!');
    RAISE EXCEPTION 'Exceeded aggregate content cap';
  EXCEPTION WHEN SQLSTATE 'LC429' THEN NULL; END;
  -- Failed content check must have rolled back the document count.
  doc := context.add_record('document', 'quota_bob', 'abc');
  PERFORM context.add_blob(repeat('b',64),3,'blob:sha256/'||repeat('b',64));
  PERFORM pg_temp.file(doc, 'c', 'text/plain', repeat('b',64));
  IF (SELECT file_bytes FROM context.upload_budget(false,NULL)) <> 0 THEN RAISE EXCEPTION 'Stored bytes unaccounted'; END IF;
  PERFORM set_config('myctx.quotas','{"per_user":{"content_bytes":0}}',true);
  PERFORM pg_temp.save(doc, p_title => 'a');
  BEGIN
    PERFORM pg_temp.save(doc, p_title => 'ab');
    RAISE EXCEPTION 'Zero was treated as unlimited';
  EXCEPTION WHEN SQLSTATE 'LC429' THEN NULL; END;
  UPDATE context.records SET archived_at=now() WHERE id=doc;
  RESET ROLE;
  IF (SELECT used FROM context.quota_usage WHERE user_id IS NULL AND resource='documents') IS DISTINCT FROM 4
    OR (SELECT used FROM context.quota_usage WHERE user_id IS NULL AND resource='content_bytes') IS DISTINCT FROM 14
    OR (SELECT used FROM context.quota_usage WHERE user_id IS NULL AND resource='file_bytes') IS DISTINCT FROM 7
    OR (SELECT used FROM context.quota_usage WHERE user_id IS NULL AND resource='embedding_bytes') IS DISTINCT FROM 10 THEN
    RAISE EXCEPTION 'Rollback or shrink left incorrect server totals';
  END IF;
  DELETE FROM context.records WHERE id = f;
  IF (SELECT jsonb_object_agg(resource, used) FROM context.quota_usage WHERE user_id IS NULL) - 'embedding_bytes'
       IS DISTINCT FROM '{"documents":3,"content_bytes":9,"file_bytes":3}'
     OR EXISTS (SELECT FROM context.quota_objects WHERE object_id=f) THEN
    RAISE EXCEPTION 'Physical deletion did not release file usage';
  END IF;
  UPDATE context.quota_usage SET period_start=period_start-interval '1 day'
    WHERE resource='embedding_bytes';
  PERFORM set_config('myctx.quotas','{"period":"day","server":{"embedding_bytes":1}}',true);
  SET LOCAL ROLE myctx_request;
  PERFORM context.reserve_embedding_bytes(1,NULL);
  RESET ROLE;
  IF (SELECT used FROM context.quota_usage WHERE user_id=bob AND resource='embedding_bytes') <> 1 THEN
    RAISE EXCEPTION 'Wrong usage after rollover';
  END IF;
END $$;
ROLLBACK;

-- Shared content stays with the creator even if another member edits or indexes
-- it. A new upload is charged to its uploader, regardless of the parent owner.
BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/blob.sql
INSERT INTO context.users (username, display_name) VALUES ('quota_owner', 'Owner'), ('quota_writer', 'Writer');
INSERT INTO context.embedding_users SELECT id FROM context.users
WHERE username IN ('quota_owner', 'quota_writer');
DO $$
DECLARE
  uploader UUID := context.resolve_user_id('quota_writer');
  creator UUID := context.resolve_user_id('quota_owner');
  doc UUID;
BEGIN
  PERFORM set_config('myctx.scopes','console:full',true);
  PERFORM set_config('myctx.user_id',creator::text,true);
  SET LOCAL ROLE myctx_request;
  INSERT INTO context.circles(name,description) VALUES ('quota_shared','Quota checks');
  INSERT INTO context.circle_members(circle,user_id,role) VALUES ('quota_shared',uploader,'write');
  doc := context.add_record('document', 'quota_shared', 'abc');
  RESET ROLE;
  INSERT INTO context.embedding_circles VALUES ('quota_shared');
  UPDATE context.users SET username='quota_renamed' WHERE id=creator;
  PERFORM set_config('myctx.user_id',uploader::text,true);
  PERFORM set_config('myctx.quotas','{
    "users":{"quota_renamed":{"content_bytes":3,"embedding_bytes":0},"quota_writer":{"file_bytes":0}}
  }',true);
  SET LOCAL ROLE myctx_request;
  IF (SELECT content_bytes FROM context.upload_budget(false, doc)) IS DISTINCT FROM 3 THEN
    RAISE EXCEPTION 'Preflight failed to use creator allowance plus previous size';
  END IF;
  BEGIN
    PERFORM pg_temp.save(doc, p_body => 'x');
    RAISE EXCEPTION 'A shared edit bypassed the renamed creator quota';
  EXCEPTION WHEN SQLSTATE 'LC429' THEN NULL; END;
  BEGIN
    PERFORM context.reserve_embedding_bytes(1,doc);
    RAISE EXCEPTION 'A shared reindex was billed to the worker';
  EXCEPTION WHEN SQLSTATE 'LC429' THEN NULL; END;
  PERFORM context.reserve_embedding_bytes(1,NULL);
  BEGIN
    PERFORM pg_temp.file(doc, 'a.txt', 'text/plain', pg_temp.blob('x'));
    RAISE EXCEPTION 'An upload bypassed the uploader cap';
  EXCEPTION WHEN SQLSTATE 'LC429' THEN NULL; END;
  RESET ROLE;
END $$;
ROLLBACK;

-- Reusing a username must not transfer the previous user's usage.
BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/blob.sql
INSERT INTO context.users (username, display_name) VALUES ('quota_first', 'Original');
SELECT
  set_config('myctx.user_id', context.resolve_user_id('quota_first')::text, true),
  set_config('myctx.scopes', 'console:full', true);
SET LOCAL ROLE myctx_request;
SELECT context.add_record('document', 'quota_first', 'A', 'abc') AS quota_doc \gset
SELECT pg_temp.file(:'quota_doc', 'file.txt', 'text/plain', pg_temp.blob('hello'));
RESET ROLE;
UPDATE context.users SET username = 'quota_original'
WHERE username = 'quota_first';
INSERT INTO context.users (username, display_name) VALUES ('quota_first', 'Unrelated');
SET LOCAL ROLE myctx_owner;
DO $$
DECLARE
  original UUID := context.resolve_user_id('quota_original');
BEGIN
  IF EXISTS (SELECT FROM context.quota_usage WHERE user_id = context.resolve_user_id('quota_first'))
     OR (SELECT used FROM context.quota_usage WHERE user_id=original AND resource='content_bytes') IS DISTINCT FROM 12
     OR (SELECT used FROM context.quota_usage WHERE user_id=original AND resource='file_bytes') IS DISTINCT FROM 5 THEN
    RAISE EXCEPTION 'Reused username changed historical ownership';
  END IF;
END $$;
ROLLBACK;

-- A size that a command finds later counts from then on.
BEGIN;
\ir ../../helpers/records.sql
INSERT INTO context.users (username) VALUES ('quota_alice');
INSERT INTO context.blobs (sha256, uri) VALUES (repeat('e', 64), 'blob:sha256/' || repeat('e', 64));
DO $$
DECLARE
  alice uuid := context.resolve_user_id('quota_alice');
  doc uuid;
BEGIN
  PERFORM set_config('myctx.user_id', alice::text, true), set_config('myctx.scopes', 'console:full', true);
  doc := context.add_record('document', 'quota_alice', 'Old');
  PERFORM pg_temp.file(doc, 'old.pdf', 'application/pdf', repeat('e', 64));
  PERFORM set_config('myctx.user_id', '', true);
  UPDATE context.record_versions SET size_bytes = 9 WHERE kind = 'file';
  IF (SELECT used FROM context.quota_usage WHERE user_id = alice AND resource = 'file_bytes') IS DISTINCT FROM 9 THEN
    RAISE EXCEPTION 'the size is not charged to the person who added the file';
  END IF;
  DELETE FROM context.record_versions;
  IF (SELECT used FROM context.quota_usage WHERE user_id = alice AND resource = 'file_bytes') IS DISTINCT FROM 0 THEN
    RAISE EXCEPTION 'deleting the file left usage behind';
  END IF;
END;
$$;
ROLLBACK;

-- Everything counts as a record, and a file also with its contents. Who uploaded the current ones pays for the vectors.
BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/blob.sql
INSERT INTO context.users (username) VALUES ('quota_mom'), ('quota_dad');
INSERT INTO context.embedding_users (user_id, include_files)
SELECT
  id,
  true
FROM context.users
WHERE username IN ('quota_mom', 'quota_dad');
DO $$
DECLARE
  mom uuid := context.resolve_user_id('quota_mom');
  dad uuid := context.resolve_user_id('quota_dad');
  file uuid;
  doc uuid;
BEGIN
  PERFORM set_config('myctx.scopes', 'console:full', true), set_config('myctx.user_id', mom::text, true),
    set_config('myctx.quotas', '{"per_user":{"documents":4,"file_bytes":9}}', true);
  SET LOCAL ROLE myctx_request;
  INSERT INTO context.circles (name) VALUES ('quota_home');
  INSERT INTO context.circle_members (circle, user_id, role) VALUES ('quota_home', dad, 'write');
  RESET ROLE;
  INSERT INTO context.embedding_circles (circle, include_files) VALUES ('quota_home', true);
  SET LOCAL ROLE myctx_request;
  doc := context.add_record('document', 'quota_home', 'Lease');
  PERFORM pg_temp.file(doc, 'b.txt', 'text/plain', pg_temp.blob('two')), pg_temp.file(doc, 'c.txt', 'text/plain', pg_temp.blob('three'));
  file := context.add_record('file', 'quota_home', 'a.txt', p_mime => 'text/plain', p_checksum => pg_temp.blob('x'));
  RESET ROLE;
  ASSERT (SELECT jsonb_object_agg(resource, used) FROM context.quota_usage WHERE user_id = mom) - 'content_bytes'
    = '{"documents":4,"file_bytes":9}', 'one document with two files, and a file on its own';

  SET LOCAL ROLE myctx_request;
  PERFORM context.reserve_embedding_bytes(5, file);
  PERFORM set_config('myctx.user_id', dad::text, true);
  PERFORM pg_temp.replace_file(file, 'text/plain', pg_temp.blob('y'));
  PERFORM set_config('myctx.user_id', mom::text, true);
  -- A new title does not change who uploaded the contents.
  PERFORM pg_temp.save(file, 'd.txt');
  PERFORM context.reserve_embedding_bytes(7, file);
  RESET ROLE;
  ASSERT (SELECT array_agg(used ORDER BY used) FROM context.quota_usage WHERE resource = 'embedding_bytes' AND user_id IS NOT NULL)
    = '{5,7}', 'the uploader of the current version pays';
  UPDATE context.embedding_circles SET include_files = false;
  SET LOCAL ROLE myctx_request;
  BEGIN
    PERFORM context.reserve_embedding_bytes(1, file);
    RAISE EXCEPTION 'FAIL: reserved for a file of a circle that does not index files';
  EXCEPTION WHEN insufficient_privilege THEN NULL; END;

  -- Early answer to an assistant: a sensitive document needs an approval before anything is uploaded for it.
  PERFORM pg_temp.sensitive(doc);
  PERFORM context.upload_budget(false, doc);
  RESET ROLE;
  INSERT INTO context.agents (user_id, agent_id, default_name) VALUES (mom, repeat('a', 64), 'Helper');
  PERFORM set_config('myctx.agent_id', repeat('a', 64), true);
  PERFORM set_config('myctx.scopes', 'context:read,context:write,vault:read,vault:write', true);
  SET LOCAL ROLE myctx_request;
  PERFORM context.upload_budget(false, NULL);
  BEGIN
    PERFORM context.upload_budget(false, doc);
    RAISE EXCEPTION 'FAIL: an assistant got the budget of a sensitive document';
  EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  RESET ROLE;

  -- A record without a counted size can still be removed for good.
  DELETE FROM context.quota_objects WHERE object_id = doc;
  DELETE FROM context.records WHERE id = doc;
  ASSERT NOT EXISTS (SELECT FROM context.records WHERE id = doc), 'removed';
END $$;
ROLLBACK;

-- The same contents count once in all versions of a file, for the person who added them first, until the last of these
-- versions is gone.
BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/blob.sql
INSERT INTO context.users (username) VALUES ('once_mom'), ('once_dad');
CREATE FUNCTION pg_temp.used() RETURNS text LANGUAGE sql SECURITY DEFINER AS $$
  SELECT string_agg(CASE WHEN user_id IS NULL THEN 'server' ELSE context.person_name(user_id) END || ' ' || used, ', ' ORDER BY user_id IS NULL, context.person_name(user_id))
  FROM context.quota_usage WHERE resource = 'file_bytes' AND used > 0
$$;
DO $$
DECLARE
  mom uuid := context.resolve_user_id('once_mom');
  dad uuid := context.resolve_user_id('once_dad');
  file uuid;
  step record;
BEGIN
  PERFORM set_config('myctx.scopes', 'console:full', true), set_config('myctx.user_id', mom::text, true);
  SET LOCAL ROLE myctx_request;
  file := context.add_record('file', 'once_mom', 'a.txt', p_mime => 'text/plain', p_checksum => pg_temp.blob('one'));
  INSERT INTO context.record_members (record_id, user_id, role) VALUES (file, dad, 'owner');
  FOR step IN SELECT * FROM (VALUES
    ('a new title', mom, $q$SELECT pg_temp.save($1, 'b.txt')$q$, 'once_mom 3, server 3'),
    ('other contents', dad, $q$SELECT pg_temp.replace_file($1, 'text/plain', pg_temp.blob('two!'))$q$, 'once_dad 4, once_mom 3, server 7'),
    ('the first contents again', dad, $q$SELECT pg_temp.replace_file($1, 'text/plain', pg_temp.blob('one'))$q$, 'once_dad 4, once_mom 3, server 7'),
    ('another type', dad, $q$SELECT pg_temp.replace_file($1, 'text/csv', pg_temp.blob('one'))$q$, 'once_dad 4, once_mom 3, server 7'),
    ('going back', mom, $q$SELECT context.restore_version($1, 5, (SELECT id FROM context.record_versions WHERE record_id = $1 AND version = 3))$q$,
      'once_dad 4, once_mom 3, server 7'),
    ('going back again', mom, $q$SELECT context.restore_version($1, 6, (SELECT id FROM context.record_versions WHERE record_id = $1 AND version = 1))$q$,
      'once_dad 4, once_mom 3, server 7'),
    ('another owner', mom, $q$DELETE FROM context.record_members WHERE record_id = $1 AND user_id = context.resolve_user_id('once_mom')$q$,
      'once_dad 4, once_mom 3, server 7')
  ) t (what, person, query, expected) LOOP
    PERFORM set_config('myctx.user_id', step.person::text, true);
    EXECUTE step.query USING file;
    ASSERT pg_temp.used() = step.expected, format('%s: %s', step.what, pg_temp.used());
  END LOOP;
  RESET ROLE;
  -- Versions 1, 2, 4, 5 and 7 have the first contents.
  DELETE FROM context.record_versions WHERE record_id = file AND version IN (1, 3);
  ASSERT pg_temp.used() = 'once_dad 4, once_mom 3, server 7', 'two versions are gone: ' || pg_temp.used();
  DELETE FROM context.record_versions WHERE record_id = file AND version IN (2, 4, 5, 6);
  ASSERT pg_temp.used() = 'once_mom 3, server 3', 'only the current version is left: ' || pg_temp.used();
  DELETE FROM context.records WHERE id = file;
  ASSERT pg_temp.used() IS NULL AND NOT EXISTS (SELECT FROM context.quota_objects), 'the file is gone';
END $$;
ROLLBACK;

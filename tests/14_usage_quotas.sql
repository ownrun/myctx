BEGIN;
INSERT INTO context.users(username, display_name, enabled)
VALUES ('quota_alice','Alice',true), ('quota_bob','Bob',true);
INSERT INTO context.embedding_users SELECT id FROM context.users WHERE username IN ('quota_alice','quota_bob');
DO $$
DECLARE
  alice UUID := context.resolve_user_id('quota_alice');
  bob UUID := context.resolve_user_id('quota_bob');
  doc UUID;
  f UUID;
BEGIN
  PERFORM set_config('lifecontext.scopes','console:full',true);
  PERFORM set_config('lifecontext.user_id',alice::text,true);
  PERFORM set_config('lifecontext.quotas','{
    "period":"day",
    "server":{"documents":2,"content_bytes":10,"file_bytes":7,"embedding_bytes":10},
    "per_user":{"documents":1,"content_bytes":6,"file_bytes":3,"embedding_bytes":8},
    "users":{"quota_alice":{"content_bytes":7,"file_bytes":4}}
  }',true);
  SET LOCAL ROLE lifecontext_vault;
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
    INSERT INTO context.items(space,title) VALUES ('quota_alice','tmp') RETURNING id INTO doc;
    INSERT INTO vault.files(item_id,filename,mime_type,data) VALUES (doc,'a.txt','text/plain','abc');
    INSERT INTO vault.files(item_id,filename,mime_type,data) VALUES (doc,'b.txt','text/plain','de');
    RAISE EXCEPTION 'Over-limit import succeeded';
  EXCEPTION WHEN SQLSTATE 'LC429' THEN NULL; END;
  RESET ROLE;
  IF EXISTS (SELECT FROM context.items WHERE id = doc)
     OR EXISTS (SELECT FROM vault.files WHERE item_id = doc)
     OR EXISTS (SELECT FROM context.audit_log WHERE item_id = doc)
     OR EXISTS (SELECT FROM context.quota_objects WHERE user_id = alice)
     OR EXISTS (SELECT FROM context.quota_usage WHERE user_id = alice) THEN
    RAISE EXCEPTION 'Partial import survived quota failure';
  END IF;
  SET LOCAL ROLE lifecontext_vault;
  INSERT INTO context.items(space,title,body) VALUES ('quota_alice','a','滤芯') RETURNING id INTO doc;
  BEGIN
    UPDATE context.items SET body = body || '!' WHERE id = doc;
    RAISE EXCEPTION 'Exceeded UTF-8 content cap';
  EXCEPTION WHEN SQLSTATE 'LC429' THEN NULL; END;
  BEGIN
    INSERT INTO context.items(space,title) VALUES ('quota_alice','b');
    RAISE EXCEPTION 'Exceeded document cap';
  EXCEPTION WHEN SQLSTATE 'LC429' THEN NULL; END;
  IF (SELECT file_bytes FROM context.upload_budget(false,NULL)) <> 4 THEN RAISE EXCEPTION 'Missing override'; END IF;
  INSERT INTO vault.files(item_id,filename,mime_type,data)
    VALUES (doc,'a.txt','text/plain',decode('61626364','hex')) RETURNING id INTO f;
  -- Failed replacement must roll back both the archive and the new charge.
  BEGIN
    UPDATE vault.files SET archived_at=now() WHERE id=f;
    INSERT INTO vault.files(item_id,filename,mime_type,data) VALUES (doc,'new.txt','text/plain','x');
    RAISE EXCEPTION 'Replacement bypassed quota';
  EXCEPTION WHEN SQLSTATE 'LC429' THEN NULL; END;
  IF NOT EXISTS (SELECT FROM vault.files WHERE id=f AND archived_at IS NULL) THEN
    RAISE EXCEPTION 'Failed replacement archived original';
  END IF;
  UPDATE vault.files SET archived_at=now() WHERE id=f;
  IF (SELECT file_bytes FROM context.upload_budget(false,NULL)) <> 0 THEN RAISE EXCEPTION 'Archive released retained bytes'; END IF;
  BEGIN
    INSERT INTO vault.files(item_id,filename,mime_type,external_uri,external_size_bytes)
      VALUES (doc,'b.txt','text/plain','blob:sha256/'||repeat('a',64),1);
    RAISE EXCEPTION 'External file exceeded cap';
  EXCEPTION WHEN SQLSTATE 'LC429' THEN NULL; END;
  PERFORM context.reserve_embedding_bytes(7,doc);
  PERFORM context.reserve_embedding_bytes(1,NULL);
  BEGIN
    PERFORM context.reserve_embedding_bytes(1,NULL);
    RAISE EXCEPTION 'Exceeded shared query and indexing budget';
  EXCEPTION WHEN SQLSTATE 'LC429' THEN NULL; END;

  PERFORM set_config('lifecontext.user_id',bob::text,true);
  BEGIN
    PERFORM context.reserve_embedding_bytes(1,doc);
    RAISE EXCEPTION 'Charged another users private item';
  EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  PERFORM context.reserve_embedding_bytes(2,NULL);
  BEGIN
    PERFORM context.reserve_embedding_bytes(1,NULL);
    RAISE EXCEPTION 'Exceeded server budget';
  EXCEPTION WHEN SQLSTATE 'LC429' THEN NULL; END;
  BEGIN
    INSERT INTO context.items(space,title) VALUES ('quota_bob','four');
    RAISE EXCEPTION 'Exceeded aggregate content cap';
  EXCEPTION WHEN SQLSTATE 'LC429' THEN NULL; END;
  -- Failed content check must have rolled back the document count.
  INSERT INTO context.items(space,title) VALUES ('quota_bob','abc') RETURNING id INTO doc;
  INSERT INTO vault.files(item_id,filename,mime_type,external_uri,external_size_bytes)
    VALUES (doc,'c.txt','text/plain','blob:sha256/'||repeat('b',64),3);
  IF (SELECT file_bytes FROM context.upload_budget(false,NULL)) <> 0 THEN RAISE EXCEPTION 'External bytes unaccounted'; END IF;
  PERFORM set_config('lifecontext.quotas','{"per_user":{"content_bytes":0}}',true);
  UPDATE context.items SET title='a' WHERE id=doc;
  UPDATE context.items SET archived_at=now() WHERE id=doc;
  BEGIN
    UPDATE context.items SET title='ab' WHERE id=doc;
    RAISE EXCEPTION 'Zero was treated as unlimited';
  EXCEPTION WHEN SQLSTATE 'LC429' THEN NULL; END;
  RESET ROLE;
  IF (SELECT used FROM context.quota_usage WHERE user_id IS NULL AND resource='documents') IS DISTINCT FROM 2
    OR (SELECT used FROM context.quota_usage WHERE user_id IS NULL AND resource='content_bytes') IS DISTINCT FROM 8
    OR (SELECT used FROM context.quota_usage WHERE user_id IS NULL AND resource='file_bytes') IS DISTINCT FROM 7
    OR (SELECT used FROM context.quota_usage WHERE user_id IS NULL AND resource='embedding_bytes') IS DISTINCT FROM 10 THEN
    RAISE EXCEPTION 'Rollback or shrink left incorrect server totals';
  END IF;
  UPDATE vault.files SET data = 'ab' WHERE id = f;
  IF (SELECT used FROM context.quota_usage WHERE user_id=alice AND resource='file_bytes') IS DISTINCT FROM 2 THEN
    RAISE EXCEPTION 'File shrink was not accounted for';
  END IF;
  DELETE FROM vault.files WHERE id = f;
  IF (SELECT used FROM context.quota_usage WHERE user_id IS NULL AND resource='file_bytes') IS DISTINCT FROM 3
     OR EXISTS (SELECT FROM context.quota_objects WHERE object_id=f) THEN
    RAISE EXCEPTION 'Physical deletion did not release file usage';
  END IF;
  UPDATE context.quota_usage SET period_start=period_start-interval '1 day'
    WHERE resource='embedding_bytes';
  PERFORM set_config('lifecontext.quotas','{"period":"day","server":{"embedding_bytes":1}}',true);
  SET LOCAL ROLE lifecontext_user;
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
INSERT INTO context.users(username,display_name) VALUES ('quota_owner','Owner'),('quota_writer','Writer');
INSERT INTO context.embedding_users SELECT id FROM context.users WHERE username IN ('quota_owner','quota_writer');
DO $$
DECLARE
  uploader UUID := context.resolve_user_id('quota_writer');
  creator UUID := context.resolve_user_id('quota_owner');
  doc UUID;
BEGIN
  PERFORM set_config('lifecontext.scopes','console:full',true);
  PERFORM set_config('lifecontext.user_id',creator::text,true);
  SET LOCAL ROLE lifecontext_vault;
  INSERT INTO context.circles(name,description) VALUES ('quota_shared','Quota checks');
  INSERT INTO context.circle_members(circle,user_id,role) VALUES ('quota_shared',uploader,'write');
  INSERT INTO context.items(space,title) VALUES ('quota_shared','abc') RETURNING id INTO doc;
  RESET ROLE;
  INSERT INTO context.embedding_circles VALUES ('quota_shared');
  UPDATE context.users SET username='quota_renamed' WHERE id=creator;
  PERFORM set_config('lifecontext.user_id',uploader::text,true);
  PERFORM set_config('lifecontext.quotas','{
    "users":{"quota_renamed":{"content_bytes":3,"embedding_bytes":0},"quota_writer":{"file_bytes":0}}
  }',true);
  SET LOCAL ROLE lifecontext_vault;
  IF (SELECT content_bytes FROM context.upload_budget(false, doc)) IS DISTINCT FROM 3 THEN
    RAISE EXCEPTION 'Preflight failed to use creator allowance plus previous size';
  END IF;
  BEGIN
    UPDATE context.items SET body='x' WHERE id=doc;
    RAISE EXCEPTION 'A shared edit bypassed the renamed creator quota';
  EXCEPTION WHEN SQLSTATE 'LC429' THEN NULL; END;
  BEGIN
    PERFORM context.reserve_embedding_bytes(1,doc);
    RAISE EXCEPTION 'A shared reindex was billed to the worker';
  EXCEPTION WHEN SQLSTATE 'LC429' THEN NULL; END;
  PERFORM context.reserve_embedding_bytes(1,NULL);
  BEGIN
    INSERT INTO vault.files(item_id,filename,mime_type,data) VALUES (doc,'a.txt','text/plain','x');
    RAISE EXCEPTION 'An upload bypassed the uploader cap';
  EXCEPTION WHEN SQLSTATE 'LC429' THEN NULL; END;
  RESET ROLE;
END $$;
ROLLBACK;

-- Exercise a real upgrade with a historical username that was reassigned.
-- The single transaction deliberately gives every audit entry the same time.
BEGIN;
SET LOCAL ROLE context;
\i migrations/20261217000002_quota_accounting.down.sql
\i migrations/20261217000001_usage_quotas.down.sql
RESET ROLE;
INSERT INTO context.users(username, display_name) VALUES ('quota_first','Original');
SELECT set_config('lifecontext.user_id', context.resolve_user_id('quota_first')::text, true),
       set_config('lifecontext.scopes','console:full',true);
SET LOCAL ROLE lifecontext_vault;
INSERT INTO context.items(space,title,body) VALUES('quota_first','A','abc') RETURNING id AS quota_doc \gset
INSERT INTO vault.files(item_id,filename,mime_type,data) VALUES(:'quota_doc','file.txt','text/plain','hello');
RESET ROLE;
UPDATE context.users SET username='quota_original' WHERE username='quota_first';
INSERT INTO context.users(username,display_name) VALUES ('quota_first','Unrelated');
SET LOCAL ROLE context;
\i migrations/20261217000001_usage_quotas.up.sql
\i migrations/20261217000002_quota_accounting.up.sql
DO $$
DECLARE
  original UUID := context.resolve_user_id('quota_original');
BEGIN
  IF EXISTS (SELECT FROM context.quota_usage WHERE user_id = context.resolve_user_id('quota_first'))
     OR (SELECT used FROM context.quota_usage WHERE user_id=original AND resource='content_bytes') IS DISTINCT FROM 4
     OR (SELECT used FROM context.quota_usage WHERE user_id=original AND resource='file_bytes') IS DISTINCT FROM 5 THEN
    RAISE EXCEPTION 'Reused username changed historical ownership';
  END IF;
END $$;
ROLLBACK;

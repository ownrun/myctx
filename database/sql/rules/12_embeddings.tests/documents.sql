-- The normal schema and all lifecycle tests must work without pgvector.
BEGIN;
\ir ../../helpers/records.sql
INSERT INTO context.users (username) VALUES ('embed_alice'), ('embed_bob');
INSERT INTO context.embedding_users SELECT id FROM context.users
WHERE username IN ('embed_alice', 'embed_bob');
DO $$
DECLARE
  alice UUID := context.resolve_user_id('embed_alice');
  bob UUID := context.resolve_user_id('embed_bob');
  article UUID;
  v REAL[] := array_fill(0.1::real, ARRAY[1024]);
BEGIN
  PERFORM set_config('myctx.user_id', alice::text, true);
  PERFORM set_config('myctx.scopes', 'context:read,context:write', true);
  SET LOCAL ROLE myctx_user;
  article := context.add_record('document', 'embed_alice', 'Example', 'abcdef');
  INSERT INTO context.record_embeddings VALUES (article,'m1',0,0,4,v), (article,'m1',1,3,6,v),
    (article,'m2',0,0,6,v);
  IF (SELECT count(*) FROM context.record_embeddings WHERE record_id=article) <> 3 THEN
    RAISE EXCEPTION 'Unexpected key collision across models or passages';
  END IF;
  BEGIN
    INSERT INTO context.record_embeddings VALUES (article,'m2',1,0,2,ARRAY[1.0]::real[]);
    RAISE EXCEPTION 'Accepted an invalid dimension';
  EXCEPTION WHEN check_violation THEN NULL; END;
  INSERT INTO context.record_embeddings VALUES (article,'compatible/v1/3/test',0,0,4,ARRAY[1,0,1]::real[]);
  BEGIN
    INSERT INTO context.record_embeddings VALUES (article,'compatible/v1/3/test',1,0,4,ARRAY[1,0]::real[]);
    RAISE EXCEPTION 'Accepted vectors with inconsistent dimensions for one model';
  EXCEPTION WHEN check_violation THEN NULL; END;
  PERFORM set_config('myctx.scopes', 'context:read', true);
  BEGIN
    INSERT INTO context.record_embeddings VALUES (article,'m3',0,0,6,v);
    RAISE EXCEPTION 'Read-only scope could write an embedding';
  EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  PERFORM set_config('myctx.scopes', 'context:read,context:write', true);
  PERFORM set_config('myctx.user_id', bob::text, true);
  IF EXISTS (SELECT FROM context.record_embeddings WHERE record_id=article) THEN
    RAISE EXCEPTION 'Unrelated user could see another personal index';
  END IF;
  BEGIN
    INSERT INTO context.record_embeddings VALUES (article,'m3',0,0,6,v);
    RAISE EXCEPTION 'Unrelated user could inject a vector';
  EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  PERFORM set_config('myctx.user_id', alice::text, true);
  PERFORM pg_temp.save(article, p_aliases => ARRAY['example']);
  IF (SELECT count(*) FROM context.record_embeddings WHERE record_id=article) <> 4 THEN
    RAISE EXCEPTION 'An alias refresh should not invalidate title/body embeddings';
  END IF;
  PERFORM pg_temp.save(article, p_title => 'Revised');
  IF EXISTS (SELECT FROM context.record_embeddings WHERE record_id=article) THEN
    RAISE EXCEPTION 'Stale chunks survived a title edit';
  END IF;
  INSERT INTO context.record_embeddings VALUES (article,'m1',0,0,6,v);
  PERFORM pg_temp.save(article, p_tags => ARRAY['no-embed']);
  BEGIN
    INSERT INTO context.record_embeddings VALUES (article,'m2',0,0,6,v);
    RAISE EXCEPTION 'Opt-out tag did not prevent indexing';
  EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  RESET ROLE;
  IF EXISTS (SELECT FROM context.record_embeddings WHERE record_id=article) THEN
    RAISE EXCEPTION 'Opt-out left cached vectors';
  END IF;
END $$;
ROLLBACK;

-- A shared article has a single cache. Live membership and article ACLs
-- govern access to it even when the article is archived.
BEGIN;
INSERT INTO context.users (username) VALUES ('embed_owner'), ('embed_reader');
INSERT INTO context.embedding_users SELECT id FROM context.users
WHERE username = 'embed_owner';
DO $$
DECLARE
  owner_id UUID := context.resolve_user_id('embed_owner');
  reader_id UUID := context.resolve_user_id('embed_reader');
  shared_id UUID;
  private_id UUID;
  v REAL[] := array_fill(0.1::real, ARRAY[1024]);
BEGIN
  PERFORM set_config('myctx.user_id', owner_id::text, true);
  PERFORM set_config('myctx.scopes', 'console:full', true);
  SET LOCAL ROLE myctx_user;
  INSERT INTO context.circles(name, description) VALUES ('embed_group','Test');
  INSERT INTO context.circle_members(circle, user_id, role)
    VALUES ('embed_group',reader_id,'read');
  shared_id := context.add_record('document', 'embed_group', 'Shared', 'text');
  private_id := context.add_record('document', 'embed_owner', 'Private', 'text');
  PERFORM set_config('myctx.scopes','context:read,context:write',true);
  BEGIN
    INSERT INTO context.record_embeddings VALUES (shared_id,'m',0,0,4,v);
    RAISE EXCEPTION 'An unenrolled circle was indexed';
  EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  RESET ROLE;
  INSERT INTO context.embedding_circles VALUES ('embed_group');
  SET LOCAL ROLE myctx_user;
  INSERT INTO context.record_embeddings VALUES (shared_id,'m',0,0,4,v);
  UPDATE context.records SET archived_at = now() WHERE id IN (shared_id,private_id);
  IF EXISTS (SELECT FROM context.record_embeddings WHERE record_id=shared_id) THEN
    RAISE EXCEPTION 'Archiving must invalidate a cached passage';
  END IF;
  INSERT INTO context.record_embeddings VALUES
    (shared_id,'m',0,0,4,v), (private_id,'m',0,0,4,v);
  PERFORM set_config('myctx.user_id',reader_id::text,true);
  IF EXISTS (SELECT FROM context.record_embeddings WHERE record_id=shared_id) THEN
    RAISE EXCEPTION 'Unenrolled reader saw a shared embedding';
  END IF;
  BEGIN
    INSERT INTO context.embedding_users VALUES (reader_id);
    RAISE EXCEPTION 'Reader could self-enroll';
  EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  RESET ROLE;
  INSERT INTO context.embedding_users VALUES (reader_id);
  SET LOCAL ROLE myctx_user;
  IF NOT EXISTS (SELECT FROM context.record_embeddings WHERE record_id=shared_id)
    OR EXISTS (SELECT FROM context.record_embeddings WHERE record_id=private_id) THEN
    RAISE EXCEPTION 'Archived cache did not follow circle visibility';
  END IF;
  BEGIN
    INSERT INTO context.record_embeddings VALUES (shared_id,'m',1,0,4,v);
    RAISE EXCEPTION 'Circle reader wrote an embedding';
  EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  RESET ROLE;
  DELETE FROM context.embedding_circles WHERE circle='embed_group';
  SET LOCAL ROLE myctx_user;
  IF EXISTS (SELECT FROM context.record_embeddings WHERE record_id=shared_id) THEN
    RAISE EXCEPTION 'Revoking circle enrollment left embeddings visible';
  END IF;
  RESET ROLE;
  INSERT INTO context.embedding_circles VALUES ('embed_group');
  SET LOCAL ROLE myctx_user;
  PERFORM set_config('myctx.user_id',owner_id::text,true);
  PERFORM set_config('myctx.scopes','console:full',true);
  DELETE FROM context.circle_members WHERE circle='embed_group' AND user_id=reader_id;
  PERFORM set_config('myctx.user_id',reader_id::text,true);
  IF EXISTS (SELECT FROM context.record_embeddings WHERE record_id=shared_id) THEN
    RAISE EXCEPTION 'Removed reader retained cache visibility';
  END IF;
END $$;
ROLLBACK;

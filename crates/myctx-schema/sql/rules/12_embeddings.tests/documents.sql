-- The normal schema and all lifecycle tests must work without pgvector.
BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/chunks.sql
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
  PERFORM set_config('myctx.scopes', 'console:full', true);
  SET LOCAL ROLE myctx_request;
  article := context.add_record('document', 'embed_alice', 'Example', 'abcdef');
  PERFORM pg_temp.chunk(article,4,0,0,'m1',v), pg_temp.chunk(article,6,0,1,'m1',v), pg_temp.chunk(article,6,0,0,'m2',v);
  IF (SELECT count(*) FROM context.record_chunks WHERE record_id=article) <> 3 THEN
    RAISE EXCEPTION 'Unexpected key collision across models or passages';
  END IF;
  BEGIN
    PERFORM pg_temp.chunk(article,2,0,1,'m2',ARRAY[1.0]::real[]);
    RAISE EXCEPTION 'Accepted an invalid dimension';
  EXCEPTION WHEN check_violation THEN NULL; END;
  PERFORM pg_temp.chunk(article,4);
  BEGIN
    PERFORM pg_temp.chunk(article,4,0,1,p_embedding => ARRAY[1,0]::real[]);
    RAISE EXCEPTION 'Accepted vectors with inconsistent dimensions for one model';
  EXCEPTION WHEN check_violation THEN NULL; END;
  BEGIN
    PERFORM pg_temp.chunk(article,7,0,0,'m3',v);
    RAISE EXCEPTION 'Accepted a chunk that ends after the text';
  EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  PERFORM set_config('myctx.scopes', 'context:read,context:write', true);
  BEGIN
    PERFORM pg_temp.chunk(article,6,0,0,'m3',v);
    RAISE EXCEPTION 'An app could write an embedding';
  EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  PERFORM set_config('myctx.scopes', 'console:full', true);
  PERFORM set_config('myctx.user_id', bob::text, true);
  IF EXISTS (SELECT FROM context.record_chunks WHERE record_id=article) THEN
    RAISE EXCEPTION 'Unrelated user could see another personal index';
  END IF;
  BEGIN
    PERFORM pg_temp.chunk(article,6,0,0,'m3',v);
    RAISE EXCEPTION 'Unrelated user could inject a vector';
  EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  PERFORM set_config('myctx.user_id', alice::text, true);
  -- A new version that changes only the tags or a date takes the chunks along.
  PERFORM pg_temp.save(article, p_aliases => ARRAY['example']), pg_temp.save(article, p_tags => ARRAY['red'], p_ends => now()),
    pg_temp.save(article, p_prefix => 'letters');
  IF (SELECT count(*) FROM context.record_chunks WHERE version_id=pg_temp.current_version(article)) <> 4 THEN
    RAISE EXCEPTION 'A save without a new title or text should keep the embeddings';
  END IF;
  PERFORM pg_temp.save(article, p_title => 'Revised');
  IF EXISTS (SELECT FROM context.record_chunks WHERE record_id=article) THEN
    RAISE EXCEPTION 'Stale chunks survived a title edit';
  END IF;
  PERFORM pg_temp.chunk(article,6,0,0,'m1',v);
  PERFORM pg_temp.save(article, p_tags => ARRAY['no-embed']);
  BEGIN
    PERFORM pg_temp.chunk(article,6,0,0,'m2',v);
    RAISE EXCEPTION 'Opt-out tag did not prevent indexing';
  EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  RESET ROLE;
  IF EXISTS (SELECT FROM context.record_chunks WHERE record_id=article) THEN
    RAISE EXCEPTION 'Opt-out left cached vectors';
  END IF;
END $$;
ROLLBACK;

-- A shared article has a single cache. Live membership and article ACLs
-- govern access to it even when the article is archived.
BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/chunks.sql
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
  SET LOCAL ROLE myctx_request;
  INSERT INTO context.circles(name, description) VALUES ('embed_group','Test');
  INSERT INTO context.circle_members(circle, user_id, role)
    VALUES ('embed_group',reader_id,'read');
  shared_id := context.add_record('document', 'embed_group', 'Shared', 'text');
  private_id := context.add_record('document', 'embed_owner', 'Private', 'text');
    BEGIN
    PERFORM pg_temp.chunk(shared_id,4,0,0,'m',v);
    RAISE EXCEPTION 'An unenrolled circle was indexed';
  EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  RESET ROLE;
  INSERT INTO context.embedding_circles VALUES ('embed_group');
  SET LOCAL ROLE myctx_request;
  PERFORM pg_temp.chunk(shared_id,4,0,0,'m',v);
  UPDATE context.records SET archived_at = now() WHERE id IN (shared_id,private_id);
  IF EXISTS (SELECT FROM context.record_chunks WHERE record_id=shared_id) THEN
    RAISE EXCEPTION 'Archiving must invalidate a cached passage';
  END IF;
  PERFORM pg_temp.chunk(shared_id,4,0,0,'m',v), pg_temp.chunk(private_id,4,0,0,'m',v);
  PERFORM set_config('myctx.user_id',reader_id::text,true);
  IF EXISTS (SELECT FROM context.record_chunks WHERE record_id=shared_id) THEN
    RAISE EXCEPTION 'Unenrolled reader saw a shared embedding';
  END IF;
  BEGIN
    INSERT INTO context.embedding_users VALUES (reader_id);
    RAISE EXCEPTION 'Reader could self-enroll';
  EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  RESET ROLE;
  INSERT INTO context.embedding_users VALUES (reader_id);
  SET LOCAL ROLE myctx_request;
  IF NOT EXISTS (SELECT FROM context.record_chunks WHERE record_id=shared_id)
    OR EXISTS (SELECT FROM context.record_chunks WHERE record_id=private_id) THEN
    RAISE EXCEPTION 'Archived cache did not follow circle visibility';
  END IF;
  BEGIN
    PERFORM pg_temp.chunk(shared_id,4,0,1,'m',v);
    RAISE EXCEPTION 'Circle reader wrote an embedding';
  EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  RESET ROLE;
  DELETE FROM context.embedding_circles WHERE circle='embed_group';
  SET LOCAL ROLE myctx_request;
  IF EXISTS (SELECT FROM context.record_chunks WHERE record_id=shared_id) THEN
    RAISE EXCEPTION 'Revoking circle enrollment left embeddings visible';
  END IF;
  RESET ROLE;
  INSERT INTO context.embedding_circles VALUES ('embed_group');
  SET LOCAL ROLE myctx_request;
  PERFORM set_config('myctx.user_id',owner_id::text,true);
  PERFORM set_config('myctx.scopes','console:full',true);
  DELETE FROM context.circle_members WHERE circle='embed_group' AND user_id=reader_id;
  PERFORM set_config('myctx.user_id',reader_id::text,true);
  IF EXISTS (SELECT FROM context.record_chunks WHERE record_id=shared_id) THEN
    RAISE EXCEPTION 'Removed reader retained cache visibility';
  END IF;
END $$;
ROLLBACK;

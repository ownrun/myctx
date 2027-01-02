-- OCR is searchable without inventing a physical page. Extracted PDF
-- pages replace the import together with any vectors made from it.
BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/blob.sql
\ir ../../helpers/search_hits.sql
INSERT INTO context.users (username) VALUES ('coverage_user');
INSERT INTO context.embedding_users (user_id) VALUES (context.resolve_user_id('coverage_user'));
CREATE FUNCTION pg_temp.chunk(file uuid, page integer, extractor integer, last integer) RETURNS void
LANGUAGE sql AS $$
  INSERT INTO context.record_chunks
    (version_id,record_id,model,extractor,page_no,chunk_no,start_char,end_char,embedding)
    VALUES(pg_temp.current_version(file),file,'compatible/v1/3/test',extractor,page,0,0,last,ARRAY[1,0,0]::real[])
$$;
DO $$
DECLARE
  uid uuid := context.resolve_user_id('coverage_user');
  file uuid;
BEGIN
  SET LOCAL ROLE myctx_request;
  PERFORM set_config('myctx.user_id',uid::text,true);
  PERFORM set_config('myctx.scopes','console:full',true);
  IF context.embedding_access('coverage_user')<2 OR context.file_embedding_access('coverage_user')<>0 THEN
    RAISE EXCEPTION 'old enrollment changed coverage';
  END IF;
  file := pg_temp.file(context.add_record('document', 'coverage_user', 'Report'),
    'report.pdf', 'application/pdf', pg_temp.blob('sample'));
  PERFORM pg_temp.page(file, 1, 'frompaperless', 2);
  IF NOT EXISTS (SELECT FROM pg_temp.hits('frompaperless')
      WHERE id=file AND extractor=2 AND excerpt='frompaperless') THEN
    RAISE EXCEPTION 'imported text is not marked';
  END IF;
  BEGIN
    PERFORM pg_temp.chunk(file, 1, 2, 3);
    RAISE EXCEPTION 'legacy enrollment enabled file indexing';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RESET ROLE;
  UPDATE context.embedding_users SET include_files=true WHERE user_id=uid;
  SET LOCAL ROLE myctx_request;
  PERFORM pg_temp.chunk(file, 1, 2, 3);
  PERFORM pg_temp.page(file, 1, 'first'), pg_temp.page(file, 2, 'second');
  IF EXISTS (SELECT FROM pg_temp.hits('frompaperless'))
     OR EXISTS (SELECT FROM context.record_chunks WHERE record_id=file)
     OR NOT EXISTS (SELECT FROM pg_temp.hits('second') WHERE page=2 AND extractor=1) THEN
    RAISE EXCEPTION 'physical pages did not replace fallback';
  END IF;
END;
$$;
ROLLBACK;

-- File embeddings require both sides of a shared enrollment. Losing
-- enrollment leaves keyword search available while losing membership does not.
BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/blob.sql
\ir ../../helpers/search_hits.sql
INSERT INTO context.users (username) VALUES ('coverage_owner'), ('coverage_reader');
INSERT INTO context.embedding_users (user_id, include_files)
SELECT
  id,
  username = 'coverage_owner'
FROM context.users
WHERE username IN ('coverage_owner', 'coverage_reader');
DO $$
DECLARE
  owner_id uuid := context.resolve_user_id('coverage_owner');
  reader_id uuid := context.resolve_user_id('coverage_reader');
  file uuid;
BEGIN
  SET LOCAL ROLE myctx_request;
  PERFORM set_config('myctx.user_id',owner_id::text,true);
  PERFORM set_config('myctx.scopes','console:full',true);
  INSERT INTO context.circles(name) VALUES('coverage_group');
  INSERT INTO context.circle_members(circle,user_id,role) VALUES('coverage_group',reader_id,'read');
  file := pg_temp.file(context.add_record('document', 'coverage_group', 'Shared'),
    'receipts.txt', 'text/plain', pg_temp.blob('sample'));
  RESET ROLE;
  INSERT INTO context.embedding_circles(circle) VALUES('coverage_group');
  SET LOCAL ROLE myctx_request;
  IF context.file_embedding_access('coverage_group')<>0 THEN
    RAISE EXCEPTION 'user enrollment upgraded a notes-only circle';
  END IF;
  RESET ROLE;
  UPDATE context.embedding_circles SET include_files=true WHERE circle='coverage_group';
  SET LOCAL ROLE myctx_request;
  INSERT INTO context.record_chunks
    (version_id,record_id,model,extractor,page_no,chunk_no,start_char,end_char,embedding)
    VALUES(pg_temp.current_version(file),file,'compatible/v1/3/test',0,0,0,0,0,ARRAY[1,0,0]::real[]);
  PERFORM set_config('myctx.user_id',reader_id::text,true);
  PERFORM set_config('myctx.scopes','context:read,vault:read',true);
  IF EXISTS (SELECT FROM context.record_chunks WHERE record_id=file) THEN
    RAISE EXCEPTION 'circle enrollment upgraded a notes-only reader';
  END IF;
  RESET ROLE;
  UPDATE context.embedding_users SET include_files=true WHERE user_id=reader_id;
  SET LOCAL ROLE myctx_request;
  IF NOT EXISTS (SELECT FROM context.record_chunks WHERE record_id=file) THEN
    RAISE EXCEPTION 'enrolled reader lost shared file matches';
  END IF;
  RESET ROLE;
  DELETE FROM context.embedding_circles WHERE circle='coverage_group';
  SET LOCAL ROLE myctx_request;
  -- Use the same keyword policies before and after membership revocation.
  SET LOCAL myctx.keyword_search = 'on';
  IF EXISTS (SELECT FROM context.record_chunks WHERE record_id=file)
     OR NOT EXISTS (SELECT FROM pg_temp.hits('receipts') WHERE id=file) THEN
    RAISE EXCEPTION 'circle withdrawal should affect semantic search only';
  END IF;
  RESET ROLE;
  INSERT INTO context.embedding_circles(circle,include_files) VALUES('coverage_group',true);
  SET LOCAL ROLE myctx_request;
  PERFORM set_config('myctx.user_id',owner_id::text,true);
  PERFORM set_config('myctx.scopes','console:full',true);
  DELETE FROM context.circle_members WHERE circle='coverage_group' AND user_id=reader_id;
  PERFORM set_config('myctx.user_id',reader_id::text,true);
  PERFORM set_config('myctx.scopes','context:read,vault:read',true);
  IF EXISTS (SELECT FROM context.record_chunks WHERE record_id=file)
     OR EXISTS (SELECT FROM pg_temp.hits('receipts')) THEN
    RAISE EXCEPTION 'former member retained shared file matches';
  END IF;
END;
$$;
ROLLBACK;

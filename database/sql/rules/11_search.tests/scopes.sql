-- Reuse the same statement plan across requests. Account and scope checks
-- must be fresh on every execution, including after a console request.
BEGIN;
\ir ../../helpers/blob.sql
SET LOCAL plan_cache_mode = force_generic_plan;
INSERT INTO context.users (username) VALUES ('scope_owner'), ('scope_other');
INSERT INTO context.embedding_users (user_id, include_files)
SELECT
  id,
  true
FROM context.users
WHERE username IN ('scope_owner', 'scope_other');
DO $$
DECLARE
  owner_id uuid := context.resolve_user_id('scope_owner');
  other_id uuid := context.resolve_user_id('scope_other');
  doc uuid;
  request record;
  counts integer[];
  filters jsonb := '{"model":"compatible/v1/3/test","extractors":[0,1],"protected":true,"tags":[]}';
BEGIN
  SET LOCAL ROLE myctx_user;
  PERFORM set_config('myctx.user_id',owner_id::text,true);
  PERFORM set_config('myctx.actor','embedding-worker',true);
  PERFORM set_config('myctx.scopes','console:full',true);
  INSERT INTO context.documents(space,title,body)
    VALUES('scope_owner','Review notes','sample') RETURNING id INTO doc;
  INSERT INTO vault.files(document_id,filename,mime_type,checksum,is_secret) VALUES
    (doc,'notes.txt','text/plain',pg_temp.blob('notes'),false),
    (doc,'private.txt','text/plain',pg_temp.blob('private'),true);
  INSERT INTO context.document_embeddings(document_id,model,chunk_no,start_char,end_char,embedding)
    VALUES(doc,'compatible/v1/3/test',0,0,6,ARRAY[1,0,0]::real[]);
  INSERT INTO context.target_embeddings
    (document_id,model,file_id,label,page_no,extractor,chunk_no,start_char,end_char,embedding)
    SELECT doc,'compatible/v1/3/test',id,filename,0,0,0,0,0,ARRAY[1,0,0]::real[]
    FROM vault.files WHERE document_id=doc;
  INSERT INTO vault.file_pages(file_id,checksum,extractor,page_no,body)
    SELECT id,checksum,1,p,'sample' FROM vault.files CROSS JOIN generate_series(1,2) p
    WHERE document_id=doc;
  INSERT INTO context.target_embeddings
    (document_id,model,file_id,label,page_no,extractor,chunk_no,start_char,end_char,embedding)
    SELECT doc,'compatible/v1/3/test',f.id,f.filename,p.page_no,1,n,n*3,n*3+3,ARRAY[1,0,0]::real[]
    FROM vault.files f JOIN vault.file_pages p ON p.file_id=f.id CROSS JOIN generate_series(0,1) n
    WHERE f.document_id=doc;

  -- Each file has a name and four chunks. The helper must return one
  -- key for the name and one for all allowed passages, even when called
  -- directly. Document readers see protected names without their text.
  FOR request IN SELECT * FROM (VALUES
    (owner_id,'console:full',           ARRAY[1,2,1,10,4,4,1]),
    (owner_id,'context:read',           ARRAY[1,0,1,1,1,0,1]),
    (owner_id,'context:read,vault:read',ARRAY[1,1,1,6,3,2,1]),
    (owner_id,'vault:read',             ARRAY[0,1,0,0,0,2,0]),
    (other_id,'console:full',           ARRAY[0,0,0,0,0,0,0]),
    (owner_id,'console:full',           ARRAY[1,2,1,10,4,4,1])
  ) AS cases(uid,scopes,expected)
  CROSS JOIN (VALUES ('point'),('embedding'),('keyword')) AS modes(mode) LOOP
    -- Exercise point reads and both search paths with the same cached plan.
    PERFORM set_config('myctx.embedding_search',CASE WHEN request.mode='embedding' THEN filters::text ELSE '' END,true);
    PERFORM set_config('myctx.keyword_search',CASE WHEN request.mode='keyword' THEN 'on' ELSE '' END,true);
    PERFORM set_config('myctx.user_id',request.uid::text,true);
    PERFORM set_config('myctx.scopes',request.scopes,true);
    SELECT ARRAY[
      (SELECT count(*) FROM context.documents WHERE id=doc),
      (SELECT count(*) FROM vault.files WHERE document_id=doc),
      (SELECT count(*) FROM context.document_embeddings WHERE document_id=doc),
      (SELECT count(*) FROM context.target_embeddings WHERE document_id=doc),
      (SELECT count(*) FROM context.visible_embedding_targets()),
      (SELECT count(*) FROM vault.file_pages),
      (SELECT count(*) FROM context.search_readable_documents())
    ] INTO counts;
    IF counts IS DISTINCT FROM request.expected THEN
      RAISE EXCEPTION 'wrong % visibility for % with %: % instead of %',
        request.mode,request.uid,request.scopes,counts,request.expected;
    END IF;
  END LOOP;
  PERFORM set_config('myctx.user_id',owner_id::text,true);
  PERFORM set_config('myctx.scopes','console:full',true);
  PERFORM set_config('myctx.embedding_search',(filters || '{"tags":["absent"]}')::text,true);
  IF EXISTS (SELECT FROM context.visible_embedding_targets())
     OR EXISTS (SELECT FROM context.document_embeddings WHERE document_id=doc)
     OR EXISTS (SELECT FROM context.target_embeddings WHERE document_id=doc) THEN
    RAISE EXCEPTION 'empty search filter expanded to the whole collection';
  END IF;
  PERFORM set_config('myctx.embedding_search',(filters || '{"model":"different"}')::text,true);
  IF EXISTS (SELECT FROM context.visible_embedding_targets()) THEN
    RAISE EXCEPTION 'search included sources from another model';
  END IF;
  PERFORM set_config('myctx.embedding_search',(filters || '{"extractors":[0]}')::text,true);
  IF (SELECT count(*) FROM context.visible_embedding_targets())<>2 THEN
    RAISE EXCEPTION 'extractor filter did not isolate filenames';
  END IF;
  PERFORM set_config('myctx.embedding_search',(filters || '{"protected":false}')::text,true);
  IF EXISTS (SELECT FROM context.visible_embedding_targets() WHERE name='private.txt')
     OR (SELECT count(*) FROM context.target_embeddings WHERE document_id=doc)<>5 THEN
    RAISE EXCEPTION 'unprotected search included protected vectors';
  END IF;
  PERFORM set_config('myctx.embedding_search',filters::text,true);
  RESET ROLE;
  UPDATE context.embedding_users SET include_files=false WHERE user_id=owner_id;
  SET LOCAL ROLE myctx_user;
  IF EXISTS (SELECT FROM context.visible_embedding_targets())
     OR EXISTS (SELECT FROM context.target_embeddings WHERE document_id=doc) THEN
    RAISE EXCEPTION 'withdrawn file enrollment retained indexed sources';
  END IF;
END;
$$;
ROLLBACK;

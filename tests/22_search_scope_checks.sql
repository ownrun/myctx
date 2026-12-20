-- Reuse the same statement plan across requests. Account and scope checks
-- must be fresh on every execution, including after a console request.
BEGIN;
SET LOCAL plan_cache_mode = force_generic_plan;
INSERT INTO context.users(username) VALUES ('scope_owner'), ('scope_other');
INSERT INTO context.embedding_users(user_id,include_files)
  SELECT id,true FROM context.users WHERE username IN ('scope_owner','scope_other');
DO $$
DECLARE
  owner_id uuid := context.resolve_user_id('scope_owner');
  other_id uuid := context.resolve_user_id('scope_other');
  doc uuid;
  request record;
  counts integer[];
BEGIN
  SET LOCAL ROLE myctx_vault;
  PERFORM set_config('myctx.user_id',owner_id::text,true);
  PERFORM set_config('myctx.actor','embedding-worker',true);
  PERFORM set_config('myctx.scopes','console:full',true);
  INSERT INTO context.documents(space,title,body)
    VALUES('scope_owner','Review notes','sample') RETURNING id INTO doc;
  INSERT INTO vault.files(document_id,filename,mime_type,data,is_secret) VALUES
    (doc,'notes.txt','text/plain','notes',false),
    (doc,'private.txt','text/plain','private',true);
  INSERT INTO context.document_embeddings(document_id,model,chunk_no,start_char,end_char,embedding)
    VALUES(doc,'compatible/v1/3/test',0,0,6,ARRAY[1,0,0]::real[]);
  INSERT INTO context.target_embeddings
    (document_id,model,file_id,label,page_no,extractor,chunk_no,start_char,end_char,embedding)
    SELECT doc,'compatible/v1/3/test',id,filename,0,0,0,0,0,ARRAY[1,0,0]::real[]
    FROM vault.files WHERE document_id=doc;

  -- Document readers see protected names. Only the console can read
  -- the protected file row directly. Ordinary names require file access.
  FOR request IN SELECT * FROM (VALUES
    (owner_id,'console:full',           ARRAY[1,2,1,2]),
    (owner_id,'context:read',           ARRAY[1,0,1,1]),
    (owner_id,'context:read,vault:read',ARRAY[1,1,1,2]),
    (owner_id,'vault:read',             ARRAY[0,1,0,0]),
    (other_id,'console:full',           ARRAY[0,0,0,0]),
    (owner_id,'console:full',           ARRAY[1,2,1,2])
  ) AS cases(uid,scopes,expected) LOOP
    PERFORM set_config('myctx.user_id',request.uid::text,true);
    PERFORM set_config('myctx.scopes',request.scopes,true);
    SELECT ARRAY[
      (SELECT count(*) FROM context.documents WHERE id=doc),
      (SELECT count(*) FROM vault.files WHERE document_id=doc),
      (SELECT count(*) FROM context.document_embeddings WHERE document_id=doc),
      (SELECT count(*) FROM context.target_embeddings WHERE document_id=doc)
    ] INTO counts;
    IF counts IS DISTINCT FROM request.expected THEN
      RAISE EXCEPTION 'wrong search visibility for % with %: % instead of %',
        request.uid,request.scopes,counts,request.expected;
    END IF;
  END LOOP;
END;
$$;
ROLLBACK;

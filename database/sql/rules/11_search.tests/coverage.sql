-- OCR is searchable without inventing a physical page. Extracted PDF
-- pages replace the import together with any vectors made from it.
BEGIN;
\ir ../../helpers/blob.sql
\ir ../../helpers/search_targets.sql
INSERT INTO context.users (username) VALUES ('coverage_user');
INSERT INTO context.embedding_users (user_id) VALUES (context.resolve_user_id('coverage_user'));
DO $$
DECLARE
  uid uuid := context.resolve_user_id('coverage_user');
  doc uuid;
  file uuid;
  digest text;
BEGIN
  SET LOCAL ROLE myctx_user;
  PERFORM set_config('myctx.user_id',uid::text,true);
  PERFORM set_config('myctx.actor','embedding-worker',true);
  PERFORM set_config('myctx.reason','test search coverage',true);
  PERFORM set_config('myctx.scopes','console:full',true);
  IF context.embedding_access('coverage_user')<2 OR context.file_embedding_access('coverage_user')<>0 THEN
    RAISE EXCEPTION 'old enrollment changed coverage';
  END IF;
  INSERT INTO context.documents(space,title) VALUES('coverage_user','Report') RETURNING id INTO doc;
  INSERT INTO vault.files(document_id,filename,mime_type,checksum)
    VALUES(doc,'report.pdf','application/pdf',pg_temp.blob('sample')) RETURNING id,checksum INTO file,digest;
  INSERT INTO vault.file_pages(file_id,checksum,extractor,page_no,body)
    VALUES(file,digest,2,1,'frompaperless');
  IF NOT EXISTS (SELECT FROM pg_temp.search_targets('frompaperless',true,1)
      WHERE file_id=file AND page IS NULL AND excerpt='frompaperless') THEN
    RAISE EXCEPTION 'incorrect OCR label';
  END IF;
  BEGIN
    INSERT INTO context.target_embeddings
      (document_id,model,file_id,label,page_no,extractor,chunk_no,start_char,end_char,embedding)
      VALUES(doc,'compatible/v1/3/test',file,'report.pdf',1,2,0,0,3,ARRAY[1,0,0]::real[]);
    RAISE EXCEPTION 'legacy enrollment enabled file indexing';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RESET ROLE;
  UPDATE context.embedding_users SET include_files=true WHERE user_id=uid;
  SET LOCAL ROLE myctx_user;
  INSERT INTO context.target_embeddings
    (document_id,model,file_id,label,page_no,extractor,chunk_no,start_char,end_char,embedding)
    VALUES(doc,'compatible/v1/3/test',file,'report.pdf',1,2,0,0,3,ARRAY[1,0,0]::real[]);
  UPDATE vault.files SET is_secret=true WHERE id=file;
  IF NOT EXISTS (SELECT FROM pg_temp.search_targets('frompaperless',true,1)
      WHERE kind='secret_file' AND page IS NULL AND excerpt IS NULL) THEN
    RAISE EXCEPTION 'incorrect protected OCR result';
  END IF;
  INSERT INTO vault.file_pages(file_id,checksum,extractor,page_no,body)
    VALUES(file,digest,1,1,'first'),(file,digest,1,2,'second');
  IF EXISTS (SELECT FROM pg_temp.search_targets('frompaperless',true,1))
     OR EXISTS (SELECT FROM context.target_embeddings WHERE file_id=file)
     OR NOT EXISTS (SELECT FROM pg_temp.search_targets('second',true,1) WHERE page=2) THEN
    RAISE EXCEPTION 'physical pages did not replace fallback';
  END IF;
END;
$$;
ROLLBACK;

-- File embeddings require both sides of a shared enrollment. Losing
-- enrollment leaves keyword search available while losing membership does not.
BEGIN;
\ir ../../helpers/blob.sql
\ir ../../helpers/search_targets.sql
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
  doc uuid;
  file uuid;
BEGIN
  SET LOCAL ROLE myctx_user;
  PERFORM set_config('myctx.user_id',owner_id::text,true);
  PERFORM set_config('myctx.actor','embedding-worker',true);
  PERFORM set_config('myctx.scopes','console:full',true);
  INSERT INTO context.circles(name) VALUES('coverage_group');
  INSERT INTO context.circle_members(circle,user_id,role) VALUES('coverage_group',reader_id,'read');
  INSERT INTO context.documents(space,title) VALUES('coverage_group','Shared') RETURNING id INTO doc;
  INSERT INTO vault.files(document_id,filename,mime_type,checksum)
    VALUES(doc,'receipts.txt','text/plain',pg_temp.blob('sample')) RETURNING id INTO file;
  RESET ROLE;
  INSERT INTO context.embedding_circles(circle) VALUES('coverage_group');
  SET LOCAL ROLE myctx_user;
  IF context.file_embedding_access('coverage_group')<>0 THEN
    RAISE EXCEPTION 'user enrollment upgraded a notes-only circle';
  END IF;
  RESET ROLE;
  UPDATE context.embedding_circles SET include_files=true WHERE circle='coverage_group';
  SET LOCAL ROLE myctx_user;
  INSERT INTO context.target_embeddings
    (document_id,model,file_id,label,page_no,extractor,chunk_no,start_char,end_char,embedding)
    VALUES(doc,'compatible/v1/3/test',file,'receipts.txt',0,0,0,0,0,ARRAY[1,0,0]::real[]);
  PERFORM set_config('myctx.user_id',reader_id::text,true);
  PERFORM set_config('myctx.scopes','context:read,vault:read',true);
  IF EXISTS (SELECT FROM context.target_embeddings WHERE file_id=file) THEN
    RAISE EXCEPTION 'circle enrollment upgraded a notes-only reader';
  END IF;
  RESET ROLE;
  UPDATE context.embedding_users SET include_files=true WHERE user_id=reader_id;
  SET LOCAL ROLE myctx_user;
  IF NOT EXISTS (SELECT FROM context.target_embeddings WHERE file_id=file) THEN
    RAISE EXCEPTION 'enrolled reader lost shared file matches';
  END IF;
  RESET ROLE;
  DELETE FROM context.embedding_circles WHERE circle='coverage_group';
  SET LOCAL ROLE myctx_user;
  -- Use the same keyword policies before and after membership revocation.
  SET LOCAL myctx.keyword_search = 'on';
  IF EXISTS (SELECT FROM context.target_embeddings WHERE file_id=file)
     OR NOT EXISTS (SELECT FROM pg_temp.search_targets('receipts',true,1) WHERE file_id=file) THEN
    RAISE EXCEPTION 'circle withdrawal should affect semantic search only';
  END IF;
  RESET ROLE;
  INSERT INTO context.embedding_circles(circle,include_files) VALUES('coverage_group',true);
  SET LOCAL ROLE myctx_user;
  PERFORM set_config('myctx.user_id',owner_id::text,true);
  PERFORM set_config('myctx.scopes','console:full',true);
  DELETE FROM context.circle_members WHERE circle='coverage_group' AND user_id=reader_id;
  PERFORM set_config('myctx.user_id',reader_id::text,true);
  PERFORM set_config('myctx.scopes','context:read,vault:read',true);
  IF EXISTS (SELECT FROM context.target_embeddings WHERE file_id=file)
     OR EXISTS (SELECT FROM pg_temp.search_targets('receipts',true,1) WHERE file_id=file) THEN
    RAISE EXCEPTION 'former member retained shared file matches';
  END IF;
END;
$$;
ROLLBACK;

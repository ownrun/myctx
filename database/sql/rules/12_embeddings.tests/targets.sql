-- A filename, a field name and an extracted passage have independent visibility.
BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/files.sql
\ir ../../helpers/blob.sql
\ir ../../helpers/search_targets.sql
INSERT INTO context.users (username) VALUES ('target_owner');
INSERT INTO context.embedding_users VALUES (context.resolve_user_id('target_owner'), true);
DO $$
DECLARE
  uid uuid := context.resolve_user_id('target_owner');
  doc uuid;
  attachment uuid;
  agent text;
  other_agent text;
  review uuid;
  ident jsonb := jsonb_build_object('issuer','test','subject','user','client_id','app',
    'binding','first','connection_until',extract(epoch FROM now())::bigint+600);
BEGIN
  SET LOCAL ROLE myctx_user;
  PERFORM set_config('myctx.user_id',uid::text,true);
  PERFORM set_config('myctx.actor','embedding-worker',true);
  PERFORM set_config('myctx.reason','test passage visibility',true);
  PERFORM set_config('myctx.scopes','console:full',true);
  doc := context.add_record('document', 'target_owner', 'Travel');
  PERFORM pg_temp.field(doc,'pin','never-index-this');
  attachment := pg_temp.file(doc, 'travel.txt', 'text/plain', pg_temp.blob('boarding'));
  PERFORM pg_temp.page(attachment, 1, 'boarding');
  INSERT INTO context.target_embeddings
    (record_id,model,file_id,label,page_no,extractor,chunk_no,start_char,end_char,embedding)
    SELECT doc,'compatible/v1/3/test',fid,label,page,page,0,0,page,ARRAY[1,0,0]::real[]
    FROM (VALUES (NULL::uuid,'pin',0),(attachment,'travel.txt',0),(attachment,'travel.txt',1))
      AS inputs(fid,label,page);
  IF (SELECT count(*) FROM context.target_embeddings) <> 3 THEN
    RAISE EXCEPTION 'incomplete index';
  END IF;
  PERFORM set_config('myctx.scopes','context:read',true);
  SELECT id INTO agent FROM context.observe_agent(ident - 'binding' - 'connection_until',extract(epoch FROM now())::bigint+600);
  SELECT id INTO other_agent FROM context.observe_agent(ident - 'binding' - 'connection_until' || '{"client_id":"second"}',extract(epoch FROM now())::bigint+600);
  PERFORM set_config('myctx.agent_id',agent,true);
  SET LOCAL ROLE myctx_user;
  IF (SELECT count(*) FROM context.target_embeddings) <> 1 OR
     EXISTS (SELECT FROM context.target_embeddings WHERE label <> 'pin') THEN
    RAISE EXCEPTION 'context reader saw ordinary files';
  END IF;
  SET LOCAL ROLE myctx_user;
  PERFORM set_config('myctx.scopes','context:read,vault:read',true);
  IF (SELECT count(*) FROM context.target_embeddings) <> 3 THEN
    RAISE EXCEPTION 'ordinary file reader lost results';
  END IF;
  PERFORM set_config('myctx.agent_id','',true);
  PERFORM set_config('myctx.scopes','console:full',true);
  IF NOT context.set_agent_access(agent,0,true,false,ARRAY[doc],'{}') THEN
    RAISE EXCEPTION 'file restriction setup failed';
  END IF;
  PERFORM set_config('myctx.agent_id',agent,true);
  PERFORM set_config('myctx.scopes','context:read,vault:read',true);
  IF EXISTS (SELECT FROM context.target_embeddings WHERE file_id IS NOT NULL) THEN
    RAISE EXCEPTION 'ordinary file vectors escaped the agent limit';
  END IF;
  PERFORM set_config('myctx.agent_id','',true);
  PERFORM set_config('myctx.scopes','console:full',true);
  PERFORM pg_temp.sensitive(attachment, true);
  IF NOT EXISTS (SELECT FROM pg_temp.search_targets('boarding',true,1) WHERE page=1 AND excerpt IS NULL)
     OR EXISTS (SELECT FROM pg_temp.search_targets('boarding',false,1)) THEN
    RAISE EXCEPTION 'incorrect protected console result';
  END IF;
  PERFORM set_config('myctx.scopes','context:read',true);
  PERFORM set_config('myctx.agent_id',agent,true);
  PERFORM set_config('myctx.secret_client',ident::text,true);
  review := (context.request_secret_target(doc,NULL,NULL,attachment)->>'review_id')::uuid;
  IF (SELECT count(*) FROM context.target_embeddings) <> 2 OR
     EXISTS (SELECT FROM context.target_embeddings WHERE page_no>0) THEN
    RAISE EXCEPTION 'pending request affected ranking';
  END IF;
  PERFORM set_config('myctx.agent_id','',true);
  PERFORM set_config('myctx.scopes','console:full',true);
  IF NOT context.decide_secret_request(review,'always') THEN RAISE EXCEPTION 'grant failed'; END IF;
  SET LOCAL ROLE myctx_user;
  PERFORM set_config('myctx.scopes','context:read',true);
  PERFORM set_config('myctx.agent_id',agent,true);
  IF (SELECT count(*) FROM context.target_embeddings) <> 3 OR
     NOT EXISTS (SELECT FROM pg_temp.search_targets('boarding',true,1) WHERE page=1 AND excerpt IS NULL) THEN
    RAISE EXCEPTION 'missing approved search';
  END IF;
  PERFORM set_config('myctx.agent_id',other_agent,true);
  IF EXISTS (SELECT FROM context.target_embeddings WHERE page_no>0) OR
     EXISTS (SELECT FROM pg_temp.search_targets('boarding',true,1)) THEN
    RAISE EXCEPTION 'another agent used the approval';
  END IF;
  SET LOCAL ROLE myctx_user;
  PERFORM set_config('myctx.agent_id','',true);
  PERFORM set_config('myctx.scopes','console:full',true);
  IF NOT context.decide_secret_request(review,'revoke') THEN RAISE EXCEPTION 'revoke failed'; END IF;
  PERFORM set_config('myctx.agent_id',agent,true);
  PERFORM set_config('myctx.scopes','context:read',true);
  IF EXISTS (SELECT FROM context.target_embeddings WHERE page_no>0) OR
     EXISTS (SELECT FROM pg_temp.search_targets('boarding',true,1)) THEN
    RAISE EXCEPTION 'revoked access still used';
  END IF;
  PERFORM set_config('myctx.agent_id','',true);
  PERFORM set_config('myctx.scopes','console:full',true);
  IF NOT context.set_agent_access(agent,1,true,false,'{}','{}') THEN
    RAISE EXCEPTION 'document restriction setup failed';
  END IF;
  PERFORM set_config('myctx.agent_id',agent,true);
  PERFORM set_config('myctx.scopes','context:read,vault:read',true);
  IF EXISTS (SELECT FROM context.target_embeddings) THEN
    RAISE EXCEPTION 'agent retained labels outside its document selection';
  END IF;
  PERFORM set_config('myctx.agent_id','',true);
  PERFORM set_config('myctx.scopes','console:full',true);
  PERFORM pg_temp.field(doc,'pin','changed'), pg_temp.field(doc,'other','value');
  RESET ROLE;
  IF NOT EXISTS (SELECT FROM context.target_embeddings WHERE record_id=doc AND file_id IS NULL AND label='pin') THEN
    RAISE EXCEPTION 'a new value removed the name from the index';
  END IF;
  SET LOCAL ROLE myctx_user;
  UPDATE context.entries SET archived_at=now() WHERE record_id=doc AND name='pin' AND archived_at IS NULL;
  RESET ROLE;
  IF EXISTS (SELECT FROM context.target_embeddings WHERE record_id=doc AND file_id IS NULL) THEN
    RAISE EXCEPTION 'removed key still indexed';
  END IF;
  SET LOCAL ROLE myctx_user;
  attachment := pg_temp.replace_file(attachment, 'text/plain', pg_temp.blob('long name'));
  INSERT INTO context.target_embeddings
    (record_id,model,file_id,label,page_no,extractor,chunk_no,start_char,end_char,embedding)
    SELECT doc,'compatible/v1/3/test',id,filename,0,0,0,0,0,ARRAY[1,0,0]::real[]
    FROM pg_temp.files WHERE id=attachment;
  PERFORM pg_temp.save(doc, p_tags => ARRAY['no-embed']);
  RESET ROLE;
  IF EXISTS (SELECT FROM context.target_embeddings WHERE record_id=doc) THEN
    RAISE EXCEPTION 'stale vectors after exclusion';
  END IF;
END;
$$;
ROLLBACK;

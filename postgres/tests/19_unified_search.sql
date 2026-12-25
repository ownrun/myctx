-- Search is discovery only, including for agents with document-only access.
BEGIN;
\ir helpers/search_targets.sql
INSERT INTO context.users(username) VALUES ('search_author'), ('search_other');
DO $$
DECLARE
  uid uuid := context.resolve_user_id('search_author');
  other_uid uuid := context.resolve_user_id('search_other');
  doc uuid;
  restricted uuid;
  agent text;
  pdf uuid;
BEGIN
  SET LOCAL ROLE myctx_vault;
  PERFORM set_config('myctx.user_id',uid::text,true);
  PERFORM set_config('myctx.actor','search-test',true);
  PERFORM set_config('myctx.reason','check search visibility',true);
  PERFORM set_config('myctx.scopes','console:full',true);
  INSERT INTO context.documents(space,title) VALUES('search_author','Home') RETURNING id INTO doc;
  INSERT INTO context.documents(space,title) VALUES('search_author','Other') RETURNING id INTO restricted;
  INSERT INTO vault.secrets(document_id,data) VALUES
    (doc,'{"wifi_password":"v1:0000000000000000:hiddenvalue", "router":"v1:0000000000000000:privatekey"}'),
    (restricted,'{"wifi_code":"v1:0000000000000000:hiddenvalue"}');
  INSERT INTO vault.files(document_id,filename,mime_type,data,is_secret) VALUES
    (doc,'wifi.pdf','application/pdf','ordinary',false) RETURNING id INTO pdf;
  INSERT INTO vault.files(document_id,filename,mime_type,data,is_secret) VALUES
    (doc,'wifi.pdf','application/pdf','protected',true),
    (restricted,'wifi.pdf','application/pdf','protected',true);
  INSERT INTO vault.file_pages(file_id,checksum,extractor,page_no,body)
    SELECT id,checksum,1,2,'indexword' FROM vault.files WHERE id=pdf;
  IF (SELECT count(*) FROM pg_temp.search_targets('wifi',true,1)) <> 5
     OR (SELECT count(*) FROM pg_temp.search_targets('wifi',false,1)) <> 1
     OR EXISTS (SELECT FROM pg_temp.search_targets('hiddenvalue',true,1))
     OR EXISTS (SELECT FROM pg_temp.search_targets('privatekey',true,1))
     OR EXISTS (SELECT FROM pg_temp.search_targets('indexword',true,2))
     OR NOT EXISTS (SELECT FROM pg_temp.search_targets('indexword',true,1) WHERE page=2) THEN
    RAISE EXCEPTION 'wrong search coverage';
  END IF;
  UPDATE vault.files SET is_secret=true WHERE id=pdf;
  PERFORM set_config('myctx.scopes','context:read,vault:read',true);
  IF EXISTS (SELECT FROM pg_temp.search_targets('indexword',true,1)) THEN
    RAISE EXCEPTION 'protected page still searchable';
  END IF;
  PERFORM set_config('myctx.scopes','console:full',true);
  INSERT INTO vault.files(document_id,filename,mime_type,data)
    VALUES (doc,'plain.txt','text/plain','ordinary');
  PERFORM set_config('myctx.user_id',other_uid::text,true);
  IF EXISTS (SELECT FROM pg_temp.search_targets('wifi',true,1)) THEN
    RAISE EXCEPTION 'search crossed account boundary';
  END IF;

  PERFORM set_config('myctx.user_id',uid::text,true);
  PERFORM set_config('myctx.scopes','context:read',true);
  SELECT id INTO agent FROM context.observe_agent(
    '{"client_id":"app","issuer":"https://example.test","subject":"user"}',
    extract(epoch FROM now())::bigint+600);
  PERFORM set_config('myctx.scopes','console:full',true);
  IF NOT vault.set_agent_access(agent,0,true,false,ARRAY[doc],'{}') THEN
    RAISE EXCEPTION 'agent setup failed';
  END IF;
  PERFORM set_config('myctx.scopes','context:read,vault:read',true);
  PERFORM set_config('myctx.agent_id',agent,true);
  IF EXISTS (SELECT FROM pg_temp.search_targets('plain',true,1)) THEN
    RAISE EXCEPTION 'agent file limit ignored';
  END IF;
  SET LOCAL ROLE myctx_user;
  PERFORM set_config('myctx.scopes','context:read',true);
  IF EXISTS (SELECT FROM pg_temp.search_targets('wifi',true,1) t WHERE t.doc=restricted)
     OR (SELECT count(*) FROM pg_temp.search_targets('wifi password',true,1)
         WHERE kind='secret_field' AND label='wifi_password' AND excerpt IS NULL) <> 1
     OR (SELECT count(*) FROM pg_temp.search_targets('wifi.pdf',true,1) WHERE kind='secret_file') <> 2
     OR EXISTS (SELECT FROM pg_temp.search_targets('wifi',false,1)) THEN
    RAISE EXCEPTION 'incorrect agent or field scope';
  END IF;
END;
$$;
ROLLBACK;

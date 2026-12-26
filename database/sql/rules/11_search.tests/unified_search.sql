-- Search is discovery only, including for agents with document-only access.
BEGIN;
\ir ../../helpers/blob.sql
SET LOCAL track_functions = 'all';
\ir ../../helpers/search_targets.sql
INSERT INTO context.users (username) VALUES ('search_author'), ('search_other');
DO $$
DECLARE
  uid uuid := context.resolve_user_id('search_author');
  other_uid uuid := context.resolve_user_id('search_other');
  doc uuid;
  restricted uuid;
  shed uuid;
  agent text;
  pdf uuid;
  wrong text;
  splits bigint;
BEGIN
  SET LOCAL ROLE myctx_user;
  PERFORM set_config('myctx.user_id',uid::text,true);
  PERFORM set_config('myctx.actor','search-test',true);
  PERFORM set_config('myctx.reason','check search visibility',true);
  PERFORM set_config('myctx.scopes','console:full',true);
  INSERT INTO context.documents(space,title) VALUES('search_author','Home') RETURNING id INTO doc;
  INSERT INTO context.documents(space,title) VALUES('search_author','Other') RETURNING id INTO restricted;
  INSERT INTO vault.secrets(document_id,data) VALUES
    (doc,'{"wifi_password":"v1:0000000000000000:hiddenvalue", "router":"v1:0000000000000000:privatekey"}'),
    (restricted,'{"wifi_code":"v1:0000000000000000:hiddenvalue"}');
  INSERT INTO vault.files(document_id,filename,mime_type,checksum,is_secret) VALUES
    (doc,'wifi.pdf','application/pdf',pg_temp.blob('ordinary'),false) RETURNING id INTO pdf;
  INSERT INTO vault.files(document_id,filename,mime_type,checksum,is_secret) VALUES
    (doc,'wifi.pdf','application/pdf',pg_temp.blob('protected'),true),
    (restricted,'wifi.pdf','application/pdf',pg_temp.blob('protected'),true);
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
  SELECT string_agg(q,', ') INTO wrong FROM (VALUES
    ('wifi password','wifi_password'),('password wifi','wifi_password'),('"wifi password"','wifi_password'),
    ('home wifi password','wifi_password'),('password home','wifi_password'),('home router','router'),
    ('code other','wifi_code'),('home "wifi password"','wifi_password'),
    ('"home" password','wifi_password'),('Passwords for HOME','wifi_password'),('what is the home wifi password','wifi_password'),
    -- The title alone, a word found nowhere, a phrase across the border or no words at all.
    ('home',NULL),('home code',NULL),('home wifi missing',NULL),('"home wifi"',NULL),
    ('"home wifi" password',NULL),('""',NULL),('"" !',NULL),
    -- Filler words alone, and operators, which search document text only.
    ('the home',NULL),('home OR password',NULL),('home password -wifi',NULL)
  ) c(q,label) WHERE label IS DISTINCT FROM
    (SELECT string_agg(t.label,',') FROM pg_temp.search_targets(q,true,1) t WHERE kind='secret_field');
  IF wrong IS NOT NULL THEN RAISE EXCEPTION 'wrong field matches for: %',wrong; END IF;
  INSERT INTO context.documents(space,title,body) VALUES('search_author','Moving','Change the home wifi password');
  IF (SELECT array_agg(i.title ORDER BY w.ordinality) FROM context.keyword_window('home wifi password',
        NULL,NULL,false,10,NULL,false,false,NULL,NULL,true,1,true,'relevance') WITH ORDINALITY w
      JOIN context.documents i ON i.id=w.doc_id) IS DISTINCT FROM '{Home,Moving}' THEN
    RAISE EXCEPTION 'a note that mentions the words came before the field';
  END IF;
  INSERT INTO context.documents(space,title) VALUES('search_author','Garden shed') RETURNING id INTO shed;
  INSERT INTO vault.secrets(document_id,data) VALUES(shed,'{"code_for_the_door":"v1:0000000000000000:hiddenvalue","is_active":"v1:0000000000000000:true"}');
  SELECT string_agg(q,', ') INTO wrong FROM (VALUES
    ('"garden shed" door','code_for_the_door'),('"shed code" door',NULL),('"shed garden" door',NULL),
    ('the shed',NULL),('what is the shed',NULL),('what is the shed door','code_for_the_door')
  ) c(q,label) WHERE label IS DISTINCT FROM
    (SELECT string_agg(t.label,',') FROM pg_temp.search_targets(q,true,1) t WHERE kind='secret_field');
  IF wrong IS NOT NULL THEN RAISE EXCEPTION 'a filler word matched a field name for: %',wrong; END IF;
  INSERT INTO context.documents(space,title) SELECT 'search_author','Lock '||n FROM generate_series(1,20) n;
  INSERT INTO vault.secrets(document_id,data)
    SELECT id,'{"pin":"v1:0000000000000000:hiddenvalue"}' FROM context.documents WHERE title LIKE 'Lock %';
  splits := coalesce(pg_stat_get_xact_function_calls('context.page_vector(text)'::regprocedure),0);
  IF (SELECT count(*) FROM pg_temp.search_targets('pin for lock',true,1)) <> 20 THEN RAISE EXCEPTION 'missing shared field name'; END IF;
  splits := coalesce(pg_stat_get_xact_function_calls('context.page_vector(text)'::regprocedure),0)-splits;
  IF splits<>0 THEN RAISE EXCEPTION 'a search split % stored names or titles into words',splits; END IF;
  UPDATE vault.files SET is_secret=true WHERE id=pdf;
  PERFORM set_config('myctx.scopes','context:read,vault:read',true);
  IF EXISTS (SELECT FROM pg_temp.search_targets('indexword',true,1)) THEN
    RAISE EXCEPTION 'protected page still searchable';
  END IF;
  PERFORM set_config('myctx.scopes','console:full',true);
  INSERT INTO vault.files(document_id,filename,mime_type,checksum)
    VALUES (doc,'plain.txt','text/plain',pg_temp.blob('ordinary'));
  PERFORM set_config('myctx.user_id',other_uid::text,true);
  IF EXISTS (SELECT FROM pg_temp.search_targets('wifi',true,1))
     OR EXISTS (SELECT FROM pg_temp.search_targets('home password',true,1))
     OR context.secret_field_names(doc) <> '{}' THEN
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
  IF context.secret_field_names(doc) IS DISTINCT FROM '{router,wifi_password}'
     OR context.secret_field_names(restricted) <> '{}'
     OR EXISTS (SELECT FROM pg_temp.search_targets('other code',true,1)) THEN
    RAISE EXCEPTION 'field names ignored the agent limit';
  END IF;
  RESET ROLE;
  -- Outside the agent, whose limits would also remove vault:read.
  PERFORM set_config('myctx.agent_id','',true);
  PERFORM set_config('myctx.scopes','vault:read',true);
  IF NOT context.has_scope('vault:read') OR context.secret_field_names(doc) <> '{}' THEN
    RAISE EXCEPTION 'field names without scope';
  END IF;
  PERFORM set_config('myctx.scopes','context:read',true);
  UPDATE context.users SET enabled=false WHERE id=uid;
  IF context.secret_field_names(doc) <> '{}' THEN RAISE EXCEPTION 'field names for a disabled user'; END IF;
  UPDATE context.users SET enabled=true WHERE id=uid;
  IF context.secret_field_names(doc) = '{}' THEN RAISE EXCEPTION 'field names lost'; END IF;
  UPDATE context.documents SET archived_at=now() WHERE id=doc;
  IF context.secret_field_names(doc) <> '{}'
     OR (SELECT array_agg(evidence) FROM context.keyword_window('home',NULL,NULL,true,10,NULL,false,false,
           NULL,NULL,true,1,true,'relevance') WHERE doc_id=doc) IS DISTINCT FROM ARRAY[NULL::jsonb]
     OR EXISTS (SELECT FROM context.keyword_window('home password',NULL,NULL,true,10,NULL,false,false,
           NULL,NULL,true,1,true,'relevance') WHERE doc_id=doc AND evidence IS NOT NULL) THEN
    RAISE EXCEPTION 'field names of an archived document';
  END IF;
END;
$$;
ROLLBACK;

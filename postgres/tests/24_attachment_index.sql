-- Check work in the real search function on a reusable plan. The index
-- should avoid reading unrelated pages for rare and absent substrings.
BEGIN;
SET LOCAL plan_cache_mode = force_generic_plan;
INSERT INTO context.users(username) VALUES ('page_owner'), ('page_other');
DO $$
DECLARE
  uid uuid := context.resolve_user_id('page_owner');
  other_uid uuid := context.resolve_user_id('page_other');
  doc uuid;
  other_doc uuid;
  pdf uuid;
  agent text;
  hit record;
  scans bigint;
  fetched bigint;
  hits bigint;
  scope text;
BEGIN
  SET LOCAL ROLE myctx_vault;
  PERFORM set_config('myctx.user_id',uid::text,true);
  PERFORM set_config('myctx.actor','embedding-worker',true);
  PERFORM set_config('myctx.scopes','console:full',true);
  INSERT INTO context.documents(space,title)
    SELECT 'page_owner','Notes '||n FROM generate_series(1,256) n;
  INSERT INTO vault.files(document_id,filename,mime_type,data)
    SELECT id,title||'.pdf','application/pdf','sample' FROM context.documents;
  SELECT document_id,id INTO STRICT doc,pdf FROM vault.files WHERE filename='Notes 1.pdf';
  SELECT document_id INTO STRICT other_doc FROM vault.files WHERE filename='Notes 2.pdf';
  INSERT INTO vault.file_pages(file_id,checksum,extractor,page_no,body)
    SELECT id,checksum,1,n,CASE WHEN id=pdf AND n>=7 THEN 'ExtraNeedle '||n
      ELSE repeat('ordinary meeting notes about people and projects ',10)||n END
    FROM vault.files CROSS JOIN generate_series(1,8) n;
  RESET ROLE;
  -- Simulate a settled index after ingestion, independent of autovacuum.
  PERFORM gin_clean_pending_list('vault.file_pages_body_trgm'::regclass);
  ANALYZE vault.file_pages, vault.files, context.documents;
  SET LOCAL myctx.keyword_search = 'on';
  PERFORM set_config('myctx.scopes','context:read,vault:read',true);
  SELECT pg_stat_get_xact_numscans('vault.file_pages_body_trgm'::regclass) INTO scans;
  SELECT pg_stat_get_xact_tuples_fetched('vault.file_pages_pkey'::regclass)
       + pg_stat_get_xact_tuples_fetched('vault.file_pages'::regclass)
       + pg_stat_get_xact_tuples_returned('vault.file_pages'::regclass) INTO fetched;
  SET LOCAL ROLE myctx_vault;
  SELECT * INTO STRICT hit FROM context.search_targets('NEEDLE',true,1,NULL);
  IF hit.file_id IS DISTINCT FROM pdf OR hit.page IS DISTINCT FROM 7
     OR hit.excerpt IS DISTINCT FROM 'ExtraNeedle 7'
     OR EXISTS (SELECT FROM context.search_targets('unmatched',true,1,NULL)) THEN
    RAISE EXCEPTION 'wrong indexed page match: %',hit;
  END IF;
  RESET ROLE;
  SELECT pg_stat_get_xact_numscans('vault.file_pages_body_trgm'::regclass)-scans INTO scans;
  SELECT pg_stat_get_xact_tuples_fetched('vault.file_pages_pkey'::regclass)
       + pg_stat_get_xact_tuples_fetched('vault.file_pages'::regclass)
       + pg_stat_get_xact_tuples_returned('vault.file_pages'::regclass)-fetched INTO fetched;
  IF scans<2 OR fetched>32 THEN
    RAISE EXCEPTION 'rare and absent terms used % trigram scans and read % pages',scans,fetched;
  END IF;
  -- Check the store's keyword window independently of the legacy helper.
  RESET myctx.keyword_search;
  SELECT pg_stat_get_xact_numscans('vault.file_pages_body_trgm'::regclass) INTO scans;
  SELECT pg_stat_get_xact_tuples_fetched('vault.file_pages_pkey'::regclass)
       + pg_stat_get_xact_tuples_fetched('vault.file_pages'::regclass)
       + pg_stat_get_xact_tuples_returned('vault.file_pages'::regclass) INTO fetched;
  SET LOCAL ROLE myctx_vault;
  SELECT w.doc_id,context.keyword_evidence(w.doc_id,w.evidence,'needle',1) AS matches INTO STRICT hit
    FROM context.keyword_window('needle',NULL,NULL,false,10,NULL,true,false,NULL,NULL,true,1,true,'relevance') w;
  IF hit.doc_id IS DISTINCT FROM doc OR hit.matches->0->>'excerpt' IS DISTINCT FROM 'ExtraNeedle 7'
     OR EXISTS (SELECT FROM context.keyword_window('unmatched',NULL,NULL,false,10,NULL,true,false,
                                                   NULL,NULL,true,1,true,'relevance')) THEN
    RAISE EXCEPTION 'wrong page in keyword window';
  END IF;
  RESET ROLE;
  SELECT pg_stat_get_xact_numscans('vault.file_pages_body_trgm'::regclass)-scans INTO scans;
  SELECT pg_stat_get_xact_tuples_fetched('vault.file_pages_pkey'::regclass)
       + pg_stat_get_xact_tuples_fetched('vault.file_pages'::regclass)
       + pg_stat_get_xact_tuples_returned('vault.file_pages'::regclass)-fetched INTO fetched;
  IF scans<2 OR fetched>32 THEN
    RAISE EXCEPTION 'keyword window used % trigram scans and read % pages',scans,fetched;
  END IF;
  SET LOCAL ROLE myctx_vault;
  IF (SELECT count(*) FROM context.keyword_window('ordinary',NULL,NULL,false,10,NULL,true,false,
                                                NULL,NULL,true,1,true,'relevance')
      WHERE evidence->0->>'page'='1')<>10 THEN
    RAISE EXCEPTION 'broad probe lost first-page matches';
  END IF;
  SET LOCAL myctx.keyword_search = 'on';
  SELECT count(*) INTO hits FROM context.search_targets('ordinary',true,1,NULL) WHERE page=1;
  IF hits<>256 OR vault.keyword_page_candidates('ordinary',1) IS NOT NULL
     OR (SELECT count(*) FROM context.search_targets('ex',true,1,NULL))<>1
     OR (SELECT count(*) FROM context.search_targets('notes',true,1,NULL))<>256
     OR EXISTS (SELECT FROM context.search_targets('needle',true,1,ARRAY[other_doc])) THEN
    RAISE EXCEPTION 'common, short, filename-only or filtered search lost coverage';
  END IF;

  -- Imported OCR has no physical page number. The probe must treat
  -- pattern syntax and its own escape character as literal input.
  PERFORM set_config('myctx.scopes','console:full',true);
  INSERT INTO vault.file_pages(file_id,checksum,extractor,page_no,body)
    SELECT id,checksum,2,1,CASE WHEN id=pdf THEN 'Tax 50%_!\due' ELSE 'Tax 5000!\due' END
    FROM vault.files WHERE document_id IN (doc,other_doc);
  IF vault.keyword_page_candidates('tax 50%_!\due',1) IS DISTINCT FROM ARRAY[pdf]
     OR NOT EXISTS (SELECT FROM context.search_targets('"Tax 50%_!\due"',true,1,NULL)
       WHERE file_id=pdf AND page IS NULL AND excerpt='Tax 50%_!\due') THEN
    RAISE EXCEPTION 'literal OCR matching changed';
  END IF;

  -- Test the owner helper directly as well as the invoker query. Only
  -- authorized, current ordinary files may contribute IDs or a fallback.
  FOREACH scope IN ARRAY ARRAY['context:read','vault:read'] LOOP
    PERFORM set_config('myctx.scopes',scope,true);
    IF vault.keyword_page_candidates('needle',1) IS DISTINCT FROM '{}'::uuid[] THEN
      RAISE EXCEPTION 'candidate exposed to %',scope;
    END IF;
  END LOOP;
  PERFORM set_config('myctx.scopes','console:full',true);
  PERFORM set_config('myctx.user_id',other_uid::text,true);
  IF vault.keyword_page_candidates('ordinary',1) IS DISTINCT FROM '{}'::uuid[] THEN
    RAISE EXCEPTION 'other account influenced candidate mode';
  END IF;
  PERFORM set_config('myctx.user_id',uid::text,true);
  PERFORM set_config('myctx.scopes','context:read',true);
  SELECT id INTO agent FROM context.observe_agent(
    '{"client_id":"app","issuer":"https://example.test","subject":"user"}',
    extract(epoch FROM now())::bigint+600);
  PERFORM set_config('myctx.scopes','console:full',true);
  IF NOT vault.set_agent_access(agent,0,true,true,ARRAY[other_doc],'{}') THEN
    RAISE EXCEPTION 'agent setup failed';
  END IF;
  PERFORM set_config('myctx.agent_id',agent,true);
  PERFORM set_config('myctx.scopes','context:read,vault:read',true);
  IF vault.keyword_page_candidates('needle',1) IS DISTINCT FROM '{}'::uuid[]
     OR EXISTS (SELECT FROM context.search_targets('needle',true,1,NULL))
     OR (SELECT count(*) FROM context.search_targets('ordinary',true,1,NULL) t WHERE t.doc=other_doc)<>1 THEN
    RAISE EXCEPTION 'selected agent saw the wrong pages';
  END IF;
  PERFORM set_config('myctx.agent_id','',true);
  PERFORM set_config('myctx.scopes','console:full',true);
  UPDATE vault.files SET is_secret=true WHERE id=pdf;
  IF vault.keyword_page_candidates('needle',1) IS DISTINCT FROM '{}'::uuid[]
     OR NOT EXISTS (SELECT FROM context.search_targets('needle',true,1,NULL)
       WHERE file_id=pdf AND kind='secret_file' AND page=7 AND excerpt IS NULL) THEN
    RAISE EXCEPTION 'protected page used the ordinary index path';
  END IF;
  PERFORM set_config('myctx.scopes','context:read,vault:read',true);
  IF EXISTS (SELECT FROM context.search_targets('needle',true,1,NULL)) THEN
    RAISE EXCEPTION 'protected text matched without approval';
  END IF;
END;
$$;
ROLLBACK;

-- Long pages live outside the table, which makes a full scan look cheap.
-- The probe must still use the index instead of reading every page.
BEGIN;
SET LOCAL plan_cache_mode = force_generic_plan;
INSERT INTO context.users(username) VALUES ('long_page_owner');
DO $$
DECLARE
  text_index oid := (SELECT i.indexrelid FROM pg_index i JOIN pg_class c ON c.reltoastrelid=i.indrelid
                     WHERE c.oid='vault.file_pages'::regclass);
  scans bigint;
  loaded bigint;
BEGIN
  -- Dead rows from other suites would make a full scan look expensive.
  TRUNCATE vault.file_pages;
  SET LOCAL ROLE myctx_vault;
  PERFORM set_config('myctx.user_id',context.resolve_user_id('long_page_owner')::text,true);
  PERFORM set_config('myctx.actor','embedding-worker',true);
  PERFORM set_config('myctx.scopes','console:full',true);
  INSERT INTO context.documents(space,title)
    SELECT 'long_page_owner','Scan '||n FROM generate_series(1,256) n;
  INSERT INTO vault.files(document_id,filename,mime_type,data)
    SELECT id,title||'.pdf','application/pdf','sample' FROM context.documents;
  INSERT INTO vault.file_pages(file_id,checksum,extractor,page_no,body)
    SELECT f.id,f.checksum,2,1,CASE WHEN f.filename='Scan 1.pdf' THEN 'LongNeedle ' ELSE '' END
      ||(SELECT string_agg(md5(f.filename||n),' ') FROM generate_series(1,150) n)
    FROM vault.files f;
  RESET ROLE;
  PERFORM gin_clean_pending_list('vault.file_pages_body_trgm'::regclass);
  ANALYZE vault.file_pages, vault.files, context.documents;
  PERFORM set_config('myctx.scopes','context:read,vault:read',true);
  scans := pg_stat_get_xact_numscans('vault.file_pages_body_trgm'::regclass);
  loaded := pg_stat_get_xact_numscans(text_index);
  SET LOCAL ROLE myctx_vault;
  IF (SELECT count(*) FROM context.keyword_window('longneedle',NULL,NULL,false,10,NULL,true,false,
                                                 NULL,NULL,true,1,true,'relevance'))<>1 THEN
    RAISE EXCEPTION 'wrong long page match';
  END IF;
  RESET ROLE;
  scans := pg_stat_get_xact_numscans('vault.file_pages_body_trgm'::regclass)-scans;
  loaded := pg_stat_get_xact_numscans(text_index)-loaded;
  IF scans<1 OR loaded>32 THEN
    RAISE EXCEPTION 'long pages used % trigram scans and loaded % page texts',scans,loaded;
  END IF;
END;
$$;
ROLLBACK;

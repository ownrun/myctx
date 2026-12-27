-- Check work in the real search function on a reusable plan. The index
-- should avoid reading unrelated pages for rare and absent words.
BEGIN;
\ir ../../helpers/files.sql
\ir ../../helpers/blob.sql
\ir ../../helpers/search_targets.sql
SET LOCAL plan_cache_mode = force_generic_plan;
INSERT INTO context.users (username) VALUES ('page_owner'), ('page_other');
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
  SET LOCAL ROLE myctx_user;
  PERFORM set_config('myctx.user_id',uid::text,true);
  PERFORM set_config('myctx.actor','embedding-worker',true);
  PERFORM set_config('myctx.scopes','console:full',true);
  INSERT INTO context.documents(space,title)
    SELECT 'page_owner','Notes '||n FROM generate_series(1,256) n;
  PERFORM vault.save_file(id, title||'.pdf', 'application/pdf', pg_temp.blob('sample'))
    FROM context.documents;
  SELECT document_id,id INTO STRICT doc,pdf FROM pg_temp.files WHERE filename='Notes 1.pdf';
  SELECT document_id INTO STRICT other_doc FROM pg_temp.files WHERE filename='Notes 2.pdf';
  INSERT INTO vault.file_pages(file_id,checksum,extractor,page_no,body)
    SELECT id,checksum,1,n,CASE WHEN id=pdf AND n>=7 THEN 'Extra needle '||n
      ELSE repeat('ordinary meeting notes about people and projects ',10)||n END
    FROM pg_temp.files CROSS JOIN generate_series(1,8) n;
  RESET ROLE;
  -- Simulate a settled index after ingestion, independent of autovacuum.
  PERFORM gin_clean_pending_list('vault.file_pages_terms'::regclass);
  ANALYZE vault.file_pages, vault.file_versions, vault.file_terms, vault.entries, context.documents;
  PERFORM set_config('myctx.scopes','context:read,vault:read',true);
  SELECT pg_stat_get_xact_numscans('vault.file_pages_terms'::regclass) INTO scans;
  SELECT pg_stat_get_xact_tuples_fetched('vault.file_pages_pkey'::regclass)
       + pg_stat_get_xact_tuples_fetched('vault.file_pages'::regclass)
       + pg_stat_get_xact_tuples_returned('vault.file_pages'::regclass) INTO fetched;
  SET LOCAL ROLE myctx_user;
  SELECT w.doc_id,context.keyword_evidence(w.doc_id,w.evidence,'NEEDLE',1) AS matches INTO STRICT hit
    FROM context.keyword_window('NEEDLE',NULL,NULL,false,10,NULL,true,false,NULL,NULL,true,1,true,'relevance') w;
  IF hit.doc_id IS DISTINCT FROM doc OR hit.matches->0->>'excerpt' IS DISTINCT FROM 'Extra needle 7'
     OR EXISTS (SELECT FROM context.keyword_window('unmatched',NULL,NULL,false,10,NULL,true,false,
                                                   NULL,NULL,true,1,true,'relevance')) THEN
    RAISE EXCEPTION 'wrong page in keyword window';
  END IF;
  RESET ROLE;
  SELECT pg_stat_get_xact_numscans('vault.file_pages_terms'::regclass)-scans INTO scans;
  SELECT pg_stat_get_xact_tuples_fetched('vault.file_pages_pkey'::regclass)
       + pg_stat_get_xact_tuples_fetched('vault.file_pages'::regclass)
       + pg_stat_get_xact_tuples_returned('vault.file_pages'::regclass)-fetched INTO fetched;
  IF scans<2 OR fetched>32 THEN
    RAISE EXCEPTION 'keyword window used % index scans and read % pages',scans,fetched;
  END IF;
  SET LOCAL ROLE myctx_user;
  IF (SELECT count(*) FROM context.keyword_window('ordinary',NULL,NULL,false,10,NULL,true,false,
                                                NULL,NULL,true,1,true,'relevance')
      WHERE evidence->0->>'page'='1')<>10 THEN
    RAISE EXCEPTION 'common word lost first-page matches';
  END IF;
  SELECT count(*) INTO hits FROM pg_temp.search_targets('ordinary',true,1) WHERE page=1;
  IF hits<>100
     OR (SELECT count(*) FROM pg_temp.search_targets('extra',true,1))<>1
     OR (SELECT count(*) FROM pg_temp.search_targets('notes',true,1))<>100 THEN
    RAISE EXCEPTION 'common, rare or filename-only search lost coverage';
  END IF;

  -- Imported OCR has no physical page number. Pattern
  -- syntax must not act as a wildcard.
  PERFORM set_config('myctx.scopes','console:full',true);
  INSERT INTO vault.file_pages(file_id,checksum,extractor,page_no,body)
    SELECT id,checksum,2,1,CASE WHEN id=pdf THEN 'Tax 50%_!\due' ELSE 'Tax 5000!\due' END
    FROM pg_temp.files WHERE document_id IN (doc,other_doc);
  IF ARRAY(SELECT file_id FROM pg_temp.search_targets('"Tax 50%_!\due"',true,1)
       WHERE page IS NULL AND excerpt='Tax 50%_!\due') IS DISTINCT FROM ARRAY[pdf] THEN
    RAISE EXCEPTION 'OCR matching changed';
  END IF;

  -- The search runs with owner privileges. Only authorized, current
  -- ordinary files may contribute a match.
  FOREACH scope IN ARRAY ARRAY['context:read','vault:read'] LOOP
    PERFORM set_config('myctx.scopes',scope,true);
    IF EXISTS (SELECT FROM pg_temp.search_targets('needle',true,1)) THEN
      RAISE EXCEPTION 'page match exposed to %',scope;
    END IF;
  END LOOP;
  PERFORM set_config('myctx.scopes','console:full',true);
  PERFORM set_config('myctx.user_id',other_uid::text,true);
  IF EXISTS (SELECT FROM pg_temp.search_targets('ordinary',true,1)) THEN
    RAISE EXCEPTION 'page match exposed to another account';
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
  IF EXISTS (SELECT FROM pg_temp.search_targets('needle',true,1))
     OR (SELECT count(*) FROM pg_temp.search_targets('ordinary',true,1) t WHERE t.doc=other_doc)<>1 THEN
    RAISE EXCEPTION 'selected agent saw the wrong pages';
  END IF;
  PERFORM set_config('myctx.agent_id','',true);
  PERFORM set_config('myctx.scopes','console:full',true);
  UPDATE vault.entries SET is_secret=true WHERE id = (SELECT entry_id FROM vault.file_versions WHERE id = pdf);
  IF NOT EXISTS (SELECT FROM pg_temp.search_targets('needle',true,1)
       WHERE file_id=pdf AND kind='secret_file' AND page=7 AND excerpt IS NULL) THEN
    RAISE EXCEPTION 'protected page used the ordinary index path';
  END IF;
  PERFORM set_config('myctx.scopes','context:read,vault:read',true);
  IF EXISTS (SELECT FROM pg_temp.search_targets('needle',true,1)) THEN
    RAISE EXCEPTION 'protected text matched without approval';
  END IF;
END;
$$;
ROLLBACK;

-- Long pages live outside the table, which makes a full scan look cheap.
-- The search must still use the index instead of reading every page.
BEGIN;
\ir ../../helpers/files.sql
\ir ../../helpers/blob.sql
SET LOCAL plan_cache_mode = force_generic_plan;
INSERT INTO context.users (username) VALUES ('long_page_owner');
DO $$
DECLARE
  text_index oid := (SELECT i.indexrelid FROM pg_index i JOIN pg_class c ON c.reltoastrelid=i.indrelid
                     WHERE c.oid='vault.file_pages'::regclass);
  scans bigint;
  loaded bigint;
BEGIN
  -- Dead rows from other suites would make a full scan look expensive.
  TRUNCATE vault.file_pages;
  SET LOCAL ROLE myctx_user;
  PERFORM set_config('myctx.user_id',context.resolve_user_id('long_page_owner')::text,true);
  PERFORM set_config('myctx.actor','embedding-worker',true);
  PERFORM set_config('myctx.scopes','console:full',true);
  INSERT INTO context.documents(space,title)
    SELECT 'long_page_owner','Scan '||n FROM generate_series(1,256) n;
  PERFORM vault.save_file(id, title||'.pdf', 'application/pdf', pg_temp.blob('sample'))
    FROM context.documents;
  INSERT INTO vault.file_pages(file_id,checksum,extractor,page_no,body)
    SELECT f.id,f.checksum,2,1,CASE WHEN f.filename='Scan 1.pdf' THEN 'LongNeedle ' ELSE '' END
      ||(SELECT string_agg(md5(f.filename||n),' ') FROM generate_series(1,150) n)
    FROM pg_temp.files f;
  RESET ROLE;
  PERFORM gin_clean_pending_list('vault.file_pages_terms'::regclass);
  ANALYZE vault.file_pages, vault.file_versions, vault.file_terms, vault.entries, context.documents;
  PERFORM set_config('myctx.scopes','context:read,vault:read',true);
  scans := pg_stat_get_xact_numscans('vault.file_pages_terms'::regclass);
  loaded := pg_stat_get_xact_numscans(text_index);
  SET LOCAL ROLE myctx_user;
  IF (SELECT count(*) FROM context.keyword_window('longneedle',NULL,NULL,false,10,NULL,true,false,
                                                 NULL,NULL,true,1,true,'relevance'))<>1 THEN
    RAISE EXCEPTION 'wrong long page match';
  END IF;
  RESET ROLE;
  scans := pg_stat_get_xact_numscans('vault.file_pages_terms'::regclass)-scans;
  loaded := pg_stat_get_xact_numscans(text_index)-loaded;
  IF scans<1 OR loaded>32 THEN
    RAISE EXCEPTION 'long pages used % index scans and loaded % page texts',scans,loaded;
  END IF;
END;
$$;
ROLLBACK;

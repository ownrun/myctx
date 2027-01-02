-- Check work in the real search function on a reusable plan. The index
-- should avoid reading unrelated pages for rare and absent words.
BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/blob.sql
\ir ../../helpers/search_hits.sql
SET LOCAL plan_cache_mode = force_generic_plan;
INSERT INTO context.users (username) VALUES ('page_owner'), ('page_other');
DO $$
DECLARE
  uid uuid := context.resolve_user_id('page_owner');
  other_uid uuid := context.resolve_user_id('page_other');
  sha text;
  pdf uuid;
  other_pdf uuid;
  agent text;
  hit record;
  scans bigint;
  fetched bigint;
  scope text;
BEGIN
  SET LOCAL ROLE myctx_request;
  PERFORM set_config('myctx.user_id',uid::text,true);
  PERFORM set_config('myctx.scopes','console:full',true);
  sha := pg_temp.blob('sample');
  PERFORM context.add_record('file','page_owner','Notes '||n||'.pdf',p_mime=>'application/pdf',p_checksum=>sha)
    FROM generate_series(1,256) n;
  SELECT id INTO STRICT pdf FROM context.records WHERE title='Notes 1.pdf';
  SELECT id INTO STRICT other_pdf FROM context.records WHERE title='Notes 2.pdf';
  INSERT INTO context.record_pages(version_id,record_id,extractor,page_no,body)
    SELECT id,record_id,1,n,CASE WHEN record_id=pdf AND n>=7 THEN 'Extra needle '||n
      ELSE repeat('ordinary meeting notes about people and projects ',10)||n END
    FROM context.record_versions CROSS JOIN generate_series(1,8) n;
  RESET ROLE;
  -- Simulate a settled index after ingestion, independent of autovacuum.
  PERFORM gin_clean_pending_list('context.record_pages_terms'::regclass);
  ANALYZE context.record_pages, context.record_versions, context.records;
  PERFORM set_config('myctx.scopes','context:read,vault:read',true);
  SELECT pg_stat_get_xact_numscans('context.record_pages_terms'::regclass) INTO scans;
  SELECT pg_stat_get_xact_tuples_fetched('context.record_pages_pkey'::regclass)
       + pg_stat_get_xact_tuples_fetched('context.record_pages'::regclass)
       + pg_stat_get_xact_tuples_returned('context.record_pages'::regclass) INTO fetched;
  SET LOCAL ROLE myctx_request;
  SELECT * INTO STRICT hit FROM pg_temp.hits('NEEDLE');
  IF hit.id IS DISTINCT FROM pdf OR hit.excerpt IS DISTINCT FROM 'Extra needle 7' OR hit.match_type<>'page'
     OR EXISTS (SELECT FROM pg_temp.hits('unmatched')) THEN
    RAISE EXCEPTION 'wrong page in search: %',hit;
  END IF;
  RESET ROLE;
  SELECT pg_stat_get_xact_numscans('context.record_pages_terms'::regclass)-scans INTO scans;
  SELECT pg_stat_get_xact_tuples_fetched('context.record_pages_pkey'::regclass)
       + pg_stat_get_xact_tuples_fetched('context.record_pages'::regclass)
       + pg_stat_get_xact_tuples_returned('context.record_pages'::regclass)-fetched INTO fetched;
  IF scans<2 OR fetched>32 THEN
    RAISE EXCEPTION 'search used % index scans and read % pages',scans,fetched;
  END IF;
  SET LOCAL ROLE myctx_request;
  IF (SELECT count(*) FROM context.search_records('ordinary') WHERE page=1)<>10
     OR (SELECT count(*) FROM pg_temp.hits('ordinary') WHERE page=1)<>100
     OR (SELECT count(*) FROM pg_temp.hits('extra'))<>1
     OR (SELECT count(*) FROM pg_temp.hits('notes'))<>100 THEN
    RAISE EXCEPTION 'common, rare or filename-only search lost coverage';
  END IF;

  -- Imported OCR has no physical page number. Pattern
  -- syntax must not act as a wildcard.
  PERFORM set_config('myctx.scopes','console:full',true);
  PERFORM pg_temp.page(pdf,1,'Tax 50%_!\due',2),pg_temp.page(other_pdf,1,'Tax 5000!\due',2);
  IF ARRAY(SELECT id FROM pg_temp.hits('"Tax 50%_!\due"')
       WHERE extractor=2 AND excerpt='Tax 50%_!\due') IS DISTINCT FROM ARRAY[pdf] THEN
    RAISE EXCEPTION 'OCR matching changed';
  END IF;

  -- The search runs with owner privileges. Only files that the caller
  -- can read may contribute a page.
  PERFORM set_config('myctx.scopes','context:read',true);
  IF EXISTS (SELECT FROM pg_temp.hits('needle')) THEN RAISE EXCEPTION 'page match without vault:read'; END IF;
  PERFORM set_config('myctx.scopes','vault:read',true);
  IF ARRAY(SELECT id FROM pg_temp.hits('needle')) IS DISTINCT FROM ARRAY[pdf] THEN
    RAISE EXCEPTION 'a token for files lost its files';
  END IF;
  PERFORM set_config('myctx.scopes','console:full',true);
  PERFORM set_config('myctx.user_id',other_uid::text,true);
  IF EXISTS (SELECT FROM pg_temp.hits('ordinary')) THEN
    RAISE EXCEPTION 'page match exposed to another account';
  END IF;
  PERFORM set_config('myctx.user_id',uid::text,true);
  PERFORM set_config('myctx.scopes','context:read',true);
  SELECT id INTO agent FROM context.observe_agent(
    '{"client_id":"app","issuer":"https://example.test","subject":"user"}',
    extract(epoch FROM now())::bigint+600);
  PERFORM set_config('myctx.scopes','console:full',true);
  IF NOT context.set_agent_access(agent,0,true,'read',ARRAY[other_pdf],'{}') THEN
    RAISE EXCEPTION 'agent setup failed';
  END IF;
  PERFORM set_config('myctx.agent_id',agent,true);
  PERFORM set_config('myctx.scopes','context:read,vault:read',true);
  IF EXISTS (SELECT FROM pg_temp.hits('needle'))
     OR ARRAY(SELECT id FROM pg_temp.hits('ordinary')) IS DISTINCT FROM ARRAY[other_pdf] THEN
    RAISE EXCEPTION 'selected agent saw the wrong pages';
  END IF;
  PERFORM set_config('myctx.agent_id','',true);
  PERFORM set_config('myctx.scopes','console:full',true);
  IF NOT context.set_agent_access(agent,1,false,'read','{}','{}') THEN RAISE EXCEPTION 'agent setup failed'; END IF;
  PERFORM pg_temp.sensitive(pdf);
  IF EXISTS (SELECT FROM pg_temp.hits('needle')) OR NOT EXISTS (SELECT FROM pg_temp.hits('"notes 1 pdf"') WHERE id=pdf) THEN
    RAISE EXCEPTION 'a person finds a sensitive file by its name only';
  END IF;
  PERFORM set_config('myctx.agent_id',agent,true);
  PERFORM set_config('myctx.scopes','context:read,vault:read',true);
  IF EXISTS (SELECT FROM pg_temp.hits('needle')) OR NOT EXISTS (SELECT FROM pg_temp.hits('"notes 1 pdf"') WHERE id=pdf) THEN
    RAISE EXCEPTION 'an assistant finds a sensitive file by its name only';
  END IF;
END;
$$;
ROLLBACK;

-- Long pages live outside the table, which makes a full scan look cheap.
-- The search must still use the index instead of reading every page.
BEGIN;
\ir ../../helpers/blob.sql
SET LOCAL plan_cache_mode = force_generic_plan;
INSERT INTO context.users (username) VALUES ('long_page_owner');
DO $$
DECLARE
  text_index oid := (SELECT i.indexrelid FROM pg_index i JOIN pg_class c ON c.reltoastrelid=i.indrelid
                     WHERE c.oid='context.record_pages'::regclass);
  sha text;
  scans bigint;
  loaded bigint;
BEGIN
  -- Dead rows from other suites would make a full scan look expensive.
  TRUNCATE context.record_pages;
  SET LOCAL ROLE myctx_request;
  PERFORM set_config('myctx.user_id',context.resolve_user_id('long_page_owner')::text,true);
  PERFORM set_config('myctx.scopes','console:full',true);
  sha := pg_temp.blob('sample');
  PERFORM context.add_record('file','long_page_owner','Scan '||n||'.pdf',p_mime=>'application/pdf',p_checksum=>sha)
    FROM generate_series(1,256) n;
  INSERT INTO context.record_pages(version_id,record_id,extractor,page_no,body)
    SELECT v.id,v.record_id,2,1,CASE WHEN v.title='Scan 1.pdf' THEN 'LongNeedle ' ELSE '' END
      ||(SELECT string_agg(md5(v.title||n),' ') FROM generate_series(1,150) n)
    FROM context.record_versions v;
  RESET ROLE;
  PERFORM gin_clean_pending_list('context.record_pages_terms'::regclass);
  ANALYZE context.record_pages, context.record_versions, context.records;
  PERFORM set_config('myctx.scopes','context:read,vault:read',true);
  scans := pg_stat_get_xact_numscans('context.record_pages_terms'::regclass);
  loaded := pg_stat_get_xact_numscans(text_index);
  SET LOCAL ROLE myctx_request;
  IF (SELECT count(*) FROM context.search_records('longneedle'))<>1 THEN
    RAISE EXCEPTION 'wrong long page match';
  END IF;
  RESET ROLE;
  scans := pg_stat_get_xact_numscans('context.record_pages_terms'::regclass)-scans;
  loaded := pg_stat_get_xact_numscans(text_index)-loaded;
  IF scans<1 OR loaded>32 THEN
    RAISE EXCEPTION 'long pages used % index scans and loaded % page texts',scans,loaded;
  END IF;
END;
$$;
ROLLBACK;

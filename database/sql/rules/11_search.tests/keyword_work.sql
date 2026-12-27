-- Measure database work inside the transaction. A larger attachment must
-- not cause an access lookup per page, even when there are no hits.
BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/files.sql
\ir ../../helpers/blob.sql
\ir ../../helpers/search_targets.sql
SET LOCAL plan_cache_mode = force_generic_plan;
SET LOCAL track_functions = 'none';
INSERT INTO context.users (username) VALUES ('keyword_owner');

DO $$
DECLARE
  uid uuid := context.resolve_user_id('keyword_owner');
  doc uuid;
  found record;
  own_file uuid;
  checks bigint;
  batches bigint;
  parents bigint;
  fetched bigint;
  hits bigint;
BEGIN
  SET LOCAL ROLE myctx_user;
  PERFORM set_config('myctx.user_id',uid::text,true);
  PERFORM set_config('myctx.actor','embedding-worker',true);
  PERFORM set_config('myctx.scopes','console:full',true);
  INSERT INTO context.records(space,title,tags)
    SELECT 'keyword_owner','Notes '||n,ARRAY['no-embed'] FROM generate_series(1,128) n;
  PERFORM pg_temp.file(id, title||'.pdf', 'application/pdf', pg_temp.blob('sample'))
    FROM context.records;
  SELECT record_id,id INTO STRICT doc,own_file FROM pg_temp.files WHERE filename='Notes 1.pdf';
  INSERT INTO context.record_pages(version_id,checksum,extractor,page_no,body)
    SELECT id,checksum,1,n,CASE WHEN id=own_file AND n>=7 THEN 'Needle '||n ELSE 'other' END
    FROM pg_temp.files CROSS JOIN generate_series(1,8) n;
  RESET ROLE;
  -- Simulate cached extraction from an older file revision. The page
  -- policy must exclude it even when read outside the search function.
  INSERT INTO context.record_pages(version_id,checksum,extractor,page_no,body)
    VALUES(own_file,repeat('0', 64),1,1,'Needle stale');
  SET LOCAL track_functions = 'all';
  SET LOCAL ROLE myctx_user;
  PERFORM set_config('myctx.scopes','context:read,vault:read',true);
  SET LOCAL myctx.keyword_search = 'on';

  -- A term on almost every page should visit each page at most once and
  -- return the first page of each file.
  SELECT pg_stat_get_xact_tuples_fetched('context.record_pages_pkey'::regclass)
       + pg_stat_get_xact_tuples_fetched('context.record_pages'::regclass)
       + pg_stat_get_xact_tuples_returned('context.record_pages'::regclass) INTO fetched;
  SELECT count(*) INTO hits FROM context.keyword_window('other',NULL,NULL,false,100,NULL,true,false,
    NULL,NULL,true,1,true,'relevance') WHERE evidence->0->>'page'='1';
  SELECT pg_stat_get_xact_tuples_fetched('context.record_pages_pkey'::regclass)
       + pg_stat_get_xact_tuples_fetched('context.record_pages'::regclass)
       + pg_stat_get_xact_tuples_returned('context.record_pages'::regclass) - fetched INTO fetched;
  IF hits<>100 OR fetched>128*8 THEN
    RAISE EXCEPTION 'common keyword fetched % pages for % first-page hits',fetched,hits;
  END IF;

  RESET ROLE;
  SELECT coalesce(pg_stat_get_xact_function_calls('context._record_access_for_user(uuid,uuid)'::regprocedure),0),
         coalesce(pg_stat_get_xact_function_calls('context._search_access()'::regprocedure),0),
         coalesce(pg_stat_get_xact_function_calls('context.vault_parent_record_meta(uuid,boolean)'::regprocedure),0)
    INTO checks,batches,parents;
  IF checks<>0 OR parents<>0 OR batches<>1 THEN
    RAISE EXCEPTION 'unexpected keyword work: % scalar checks, % parent lookups, % batches',checks,parents,batches;
  END IF;
  SET LOCAL ROLE myctx_user;

  -- No enrollment. The earliest matching physical page wins.
  SELECT * INTO STRICT found FROM pg_temp.search_targets('needle',true,1);
  IF found.file_id IS DISTINCT FROM own_file OR found.page IS DISTINCT FROM 7
     OR found.excerpt IS DISTINCT FROM 'Needle 7'
     OR EXISTS (SELECT FROM context.record_pages WHERE version_id=own_file AND checksum=repeat('0', 64))
     OR EXISTS (SELECT FROM pg_temp.search_targets('missing',true,1)) THEN
    RAISE EXCEPTION 'incorrect keyword matches: %',found;
  END IF;
  -- Reuse the same plan across changes in agent, archive and account state.
  PERFORM set_config('myctx.agent_id','unknown',true);
  IF EXISTS (SELECT FROM context.search_readable_records())
     OR EXISTS (SELECT FROM pg_temp.search_targets('needle',true,1)) THEN
    RAISE EXCEPTION 'unregistered agent retained keyword access';
  END IF;
  PERFORM set_config('myctx.agent_id','',true);
  PERFORM set_config('myctx.scopes','console:full',true);
  UPDATE context.records SET archived_at=now() WHERE id=doc;
  IF EXISTS (SELECT FROM context.record_pages WHERE version_id=own_file)
     OR EXISTS (SELECT FROM pg_temp.search_targets('needle',true,1)) THEN
    RAISE EXCEPTION 'archived parent retained searchable pages';
  END IF;
  RESET ROLE;
  UPDATE context.users SET enabled=false WHERE id=uid;
  SET LOCAL ROLE myctx_user;
  IF EXISTS (SELECT FROM context.search_readable_records()) OR EXISTS (SELECT FROM context.record_pages) THEN
    RAISE EXCEPTION 'disabled account retained keyword access';
  END IF;
END;
$$;
ROLLBACK;

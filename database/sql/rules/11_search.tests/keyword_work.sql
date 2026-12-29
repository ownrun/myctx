-- Measure database work inside the transaction. More files and pages must
-- not cause an access lookup per row, even when there are no hits.
BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/blob.sql
\ir ../../helpers/search_hits.sql
SET LOCAL plan_cache_mode = force_generic_plan;
SET LOCAL track_functions = 'none';
INSERT INTO context.users (username) VALUES ('keyword_owner');
CREATE FUNCTION pg_temp.calls(f regprocedure) RETURNS bigint LANGUAGE sql AS $$
  SELECT coalesce(pg_stat_get_xact_function_calls(f),0)
$$;
CREATE FUNCTION pg_temp.read_pages() RETURNS bigint LANGUAGE sql AS $$
  SELECT pg_stat_get_xact_tuples_fetched('context.record_pages_pkey'::regclass)
       + pg_stat_get_xact_tuples_fetched('context.record_pages'::regclass)
       + pg_stat_get_xact_tuples_returned('context.record_pages'::regclass)
$$;

DO $$
DECLARE
  uid uuid := context.resolve_user_id('keyword_owner');
  sha text;
  found record;
  own_file uuid;
  old_version uuid;
  fetched bigint;
  hits bigint;
  scans bigint;
BEGIN
  SET LOCAL ROLE myctx_user;
  PERFORM set_config('myctx.user_id',uid::text,true);
  PERFORM set_config('myctx.scopes','console:full',true);
  sha := pg_temp.blob('sample');
  PERFORM context.add_record('document','keyword_owner','Notes '||n),
      context.add_record('file','keyword_owner','Notes '||n||'.pdf',p_mime=>'application/pdf',p_checksum=>sha)
    FROM generate_series(1,128) n;
  SELECT id INTO STRICT own_file FROM context.records WHERE title='Notes 1.pdf';
  old_version := pg_temp.current_version(own_file);
  PERFORM pg_temp.replace_file(own_file,'application/pdf',pg_temp.blob('new'));
  INSERT INTO context.record_pages(version_id,record_id,extractor,page_no,body)
    SELECT v.id,v.record_id,1,n,CASE WHEN v.record_id=own_file AND n>=7 THEN 'Needle '||n ELSE 'other' END
    FROM context.record_versions v JOIN context.records r ON r.id=v.record_id AND r.kind='file' CROSS JOIN generate_series(1,8) n
    WHERE v.replaced_at IS NULL;
  RESET ROLE;
  -- A page of a replaced version cannot be added. Neither the page policy nor
  -- the search, which runs as the owner, may use one that is there anyway.
  ALTER TABLE context.record_pages DISABLE TRIGGER lock_page_version;
  INSERT INTO context.record_pages(version_id,record_id,extractor,page_no,body)
    VALUES(old_version,own_file,1,1,'Needle stale');
  ALTER TABLE context.record_pages ENABLE TRIGGER lock_page_version;
  SET LOCAL track_functions = 'all';
  SET LOCAL ROLE myctx_user;
  PERFORM set_config('myctx.scopes','context:read,vault:read',true);

  -- A term on almost every page should visit each page at most once and
  -- return the first page of each file.
  fetched := pg_temp.read_pages();
  SELECT count(*) INTO hits FROM context.search_records('other',p_limit=>100) WHERE page=1;
  fetched := pg_temp.read_pages()-fetched;
  IF hits<>100 OR fetched>129*8 THEN
    RAISE EXCEPTION 'common keyword fetched % pages for % first-page hits',fetched,hits;
  END IF;
  -- One batch answers the access to all records.
  RESET ROLE;
  IF pg_temp.calls('context.my_records()')<>1 OR pg_temp.calls('context.my_record_access(uuid)')<>0
     OR pg_temp.calls('context.may_read(uuid)')<>0 THEN
    RAISE EXCEPTION 'unexpected keyword work: % batches, % and % single checks',pg_temp.calls('context.my_records()'),
      pg_temp.calls('context.my_record_access(uuid)'),pg_temp.calls('context.may_read(uuid)');
  END IF;
  -- Words, phrases and exclusions that nobody has are looked up in the index, and not in every text.
  ANALYZE context.record_words;
  scans := pg_stat_get_xact_numscans('context.record_words'::regclass);
  SET LOCAL ROLE myctx_user;
  IF EXISTS (SELECT FROM context.search_records('nowhere')) OR EXISTS (SELECT FROM context.search_records('"nowhere here"'))
     OR EXISTS (SELECT FROM context.search_records('elsewhere -nowhere')) THEN
    RAISE EXCEPTION 'unexpected hit';
  END IF;
  IF pg_stat_get_xact_numscans('context.record_words'::regclass)<>scans THEN
    RAISE EXCEPTION 'a missing word, phrase or exclusion read all texts';
  END IF;
  -- To show the hits, only the shown ones are checked, a few times each.
  hits := pg_temp.calls('context.my_record_access(uuid)');
  IF (SELECT count(*) FROM context.search('notes',p_limit=>5))<>5 THEN RAISE EXCEPTION 'missing hits'; END IF;
  hits := pg_temp.calls('context.my_record_access(uuid)')-hits;
  IF hits>30 OR pg_temp.calls('context.my_records()')<>5 THEN
    RAISE EXCEPTION '5 results took % single checks and % batches',hits,pg_temp.calls('context.my_records()');
  END IF;

  -- The earliest matching physical page wins.
  SELECT * INTO STRICT found FROM pg_temp.hits('needle');
  IF found.id IS DISTINCT FROM own_file OR found.page IS DISTINCT FROM 7
     OR found.excerpt IS DISTINCT FROM 'Needle 7'
     OR EXISTS (SELECT FROM context.record_pages WHERE version_id=old_version)
     OR EXISTS (SELECT FROM pg_temp.hits('stale'))
     OR EXISTS (SELECT FROM pg_temp.hits('missing')) THEN
    RAISE EXCEPTION 'incorrect keyword matches: %',found;
  END IF;
  -- Reuse the same plan across changes in agent, archive and account state.
  PERFORM set_config('myctx.agent_id','unknown',true);
  IF EXISTS (SELECT FROM context.search_records()) OR EXISTS (SELECT FROM pg_temp.hits('needle')) THEN
    RAISE EXCEPTION 'unregistered agent retained keyword access';
  END IF;
  PERFORM set_config('myctx.agent_id','',true);
  PERFORM set_config('myctx.scopes','console:full',true);
  UPDATE context.records SET archived_at=now() WHERE id=own_file;
  IF EXISTS (SELECT FROM pg_temp.hits('needle')) OR EXISTS (SELECT FROM context.search_records('needle',p_archived=>true)) THEN
    RAISE EXCEPTION 'archived file retained searchable pages';
  END IF;
  IF NOT EXISTS (SELECT FROM context.search_records('"notes 1 pdf"',p_archived=>true) WHERE record_id=own_file) THEN
    RAISE EXCEPTION 'archived file lost its name';
  END IF;
  RESET ROLE;
  UPDATE context.users SET enabled=false WHERE id=uid;
  SET LOCAL ROLE myctx_user;
  IF EXISTS (SELECT FROM context.search_records()) OR EXISTS (SELECT FROM context.record_pages) THEN
    RAISE EXCEPTION 'disabled account retained keyword access';
  END IF;
END;
$$;
ROLLBACK;

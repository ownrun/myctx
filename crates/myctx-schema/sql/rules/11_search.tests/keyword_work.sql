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
-- Of the tables that the filters for files need, with their indexes.
CREATE FUNCTION pg_temp.read_rows() RETURNS bigint LANGUAGE sql AS $$
  SELECT sum(pg_stat_get_xact_tuples_fetched(t)+pg_stat_get_xact_tuples_returned(t)
             +(SELECT sum(pg_stat_get_xact_tuples_returned(i.indexrelid)) FROM pg_index i WHERE i.indrelid=t))
  FROM unnest('{context.record_versions,context.record_links}'::regclass[]) t
$$;

DO $$
DECLARE
  uid uuid := context.resolve_user_id('keyword_owner');
  sha text;
  found record;
  own_file uuid;
  own_document uuid;
  old_version uuid;
  fetched bigint;
  hits bigint;
  scans bigint;
  other uuid;
  batches bigint;
  filter text;
BEGIN
  SET LOCAL ROLE myctx_request;
  PERFORM set_config('myctx.user_id',uid::text,true);
  PERFORM set_config('myctx.scopes','console:full',true);
  sha := pg_temp.blob('sample');
  PERFORM context.add_record('document','keyword_owner','Notes '||n),
      context.add_record('file','keyword_owner','Notes '||n||'.pdf',p_mime=>'application/pdf',p_checksum=>sha)
    FROM generate_series(1,128) n;
  SELECT id INTO STRICT own_file FROM context.records WHERE title='Notes 1.pdf';
  SELECT id INTO STRICT own_document FROM context.records WHERE title='Notes 1';
  INSERT INTO context.record_links(from_id,to_id,relation) VALUES (own_document,own_file,'attachment');
  -- The text of the replaced version stays. Neither the page policy nor the search, which runs as the owner, may use it.
  old_version := pg_temp.current_version(own_file);
  PERFORM pg_temp.page(own_file,1,'Needle stale');
  PERFORM pg_temp.replace_file(own_file,'application/pdf',pg_temp.blob('new'));
  INSERT INTO context.record_pages(version_id,record_id,extractor,page_no,body)
    SELECT v.id,v.record_id,1,n,CASE WHEN v.record_id=own_file AND n>=7 THEN 'Needle '||n ELSE 'other' END
    FROM context.record_versions v JOIN context.records r ON r.id=v.record_id AND r.kind='file' CROSS JOIN generate_series(1,8) n
    WHERE v.replaced_at IS NULL;
  RESET ROLE;
  SET LOCAL track_functions = 'all';
  SET LOCAL ROLE myctx_request;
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
  SET LOCAL ROLE myctx_request;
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

  -- The filters for files look up each own file once, and nothing of anybody else. The next lines add more of theirs.
  -- Only p_attached reads all links, but once: with many own records that is faster than to look up each one.
  RESET ROLE;
  INSERT INTO context.users (username) VALUES ('keyword_other') RETURNING id INTO other;
  SET LOCAL ROLE myctx_request;
  PERFORM set_config('myctx.user_id',other::text,true);
  PERFORM set_config('myctx.scopes','console:full',true);
  sha := pg_temp.blob('other');
  PERFORM context.add_record('file','keyword_other','Notes '||n||'.png',p_mime=>'image/png',p_checksum=>sha,
      p_attach_to=>context.add_record('document','keyword_other','Notes '||n))
    FROM generate_series(1,400) n;
  PERFORM set_config('myctx.user_id',uid::text,true);
  RESET ROLE;
  ANALYZE context.records, context.record_versions, context.record_links;
  SET LOCAL ROLE myctx_request;
  PERFORM set_config('myctx.scopes','context:read,vault:read',true);
  batches := pg_temp.calls('context.my_records()');
  FOREACH filter IN ARRAY ARRAY['p_file_type=>''pdf''','p_file_type=>''hidden''','p_attached=>false',
      format('p_document=>%L',own_document)] LOOP
    fetched := pg_temp.read_rows();
    EXECUTE format('SELECT count(*) FROM context.search_records(''notes'',p_limit=>100,%s)',filter) INTO hits;
    fetched := pg_temp.read_rows()-fetched;
    -- No version is read to find that no file is hidden.
    IF hits<>(CASE WHEN filter LIKE 'p_document%' THEN 1 WHEN filter LIKE '%hidden%' THEN 0 ELSE 100 END)
       OR fetched>(CASE WHEN filter LIKE 'p_attached%' THEN 2500 WHEN filter LIKE '%hidden%' THEN 0 ELSE 800 END) THEN
      RAISE EXCEPTION '% gave % hits and read % rows',filter,hits,fetched;
    END IF;
  END LOOP;
  RESET ROLE;
  IF pg_temp.calls('context.my_records()')-batches<>4 THEN
    RAISE EXCEPTION 'the filters for files took % batches',pg_temp.calls('context.my_records()')-batches;
  END IF;
  SET LOCAL ROLE myctx_request;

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
  IF EXISTS (SELECT FROM pg_temp.hits('needle')) THEN RAISE EXCEPTION 'found an archived file without the filter'; END IF;
  IF (SELECT h.page FROM context.search_records('needle',p_archived=>'only') h WHERE h.record_id=own_file) IS DISTINCT FROM 7 THEN
    RAISE EXCEPTION 'archived file lost its pages';
  END IF;
  IF NOT EXISTS (SELECT FROM context.search_records('"notes 1 pdf"',p_archived=>'include') WHERE record_id=own_file) THEN
    RAISE EXCEPTION 'archived file lost its name';
  END IF;
  RESET ROLE;
  UPDATE context.users SET enabled=false WHERE id=uid;
  SET LOCAL ROLE myctx_request;
  IF EXISTS (SELECT FROM context.search_records()) OR EXISTS (SELECT FROM context.record_pages) THEN
    RAISE EXCEPTION 'disabled account retained keyword access';
  END IF;
END;
$$;
ROLLBACK;

-- Compare the application window with the independent RLS-invoker SQL
-- ranking path. No title or attachment in this fixture matches the query.
BEGIN;
SET LOCAL plan_cache_mode=force_generic_plan;
SET LOCAL track_functions='all';
INSERT INTO context.users(username) VALUES ('rank_owner');
SELECT set_config('myctx.user_id',context.resolve_user_id('rank_owner')::text,true);
SET LOCAL ROLE myctx_vault;
SET LOCAL myctx.scopes='console:full';
INSERT INTO context.documents(space,title,body,tags)
SELECT 'rank_owner','Memo '||n,body,ARRAY['selected']
FROM unnest(ARRAY['repo review','review of the repo','repo review draft',
    'repo only','review','repo review','outside the query','zircon']) WITH ORDINALITY f(body,n);
INSERT INTO context.documents(space,title,body)
SELECT 'rank_owner','Extra '||n,'zirconn recording' FROM generate_series(1,128) n;

DO $$
DECLARE
    q text;
    n integer;
    expected jsonb;
    actual jsonb;
    aid text;
    selected uuid;
    before_checks bigint;
    before_batches bigint;
    scalar_check regprocedure := 'context.my_document_access(uuid)'::regprocedure;
    batch_check regprocedure := 'context._search_access()'::regprocedure;
BEGIN
    IF has_function_privilege('context._expand_readable(text,uuid[])','EXECUTE')
       OR has_function_privilege('context._rank_keywords(text,integer,uuid[],uuid[])','EXECUTE')
       THEN RAISE EXCEPTION 'Untrusted callers can provide a readable set'; END IF;

    FOREACH q IN ARRAY ARRAY['repo review','"repo review"','repo -draft',
            'review OR repo','"repo review" -draft','revieww','noresults'] LOOP
        FOREACH n IN ARRAY ARRAY[1,10] LOOP
            SELECT jsonb_agg(jsonb_build_array(id,terms::text,score,match_type) ORDER BY ordinality)
            INTO expected FROM context.rank_search(q,NULL,ARRAY['selected'],false,n,NULL) WITH ORDINALITY;
            SELECT jsonb_agg(jsonb_build_array(doc_id,query_terms,relevance,match_kind) ORDER BY ordinality)
            INTO actual FROM context.keyword_window(q,NULL,ARRAY['selected'],false,n,NULL,false,false,
                NULL,NULL,true,1,false,'relevance') WITH ORDINALITY;
            IF (expected IS NULL) IS DISTINCT FROM (q='noresults')
               OR (q='revieww' AND expected->0->>3 IS DISTINCT FROM 'fuzzy') THEN
                RAISE EXCEPTION 'Missing reference hit or wrong match type for %: %',q,expected;
            END IF;
            IF actual IS DISTINCT FROM expected THEN
                RAISE EXCEPTION 'Rank mismatch for % at %: % vs %',q,n,actual,expected;
            END IF;
        END LOOP;
    END LOOP;

    -- Exact spelling outside the tag filter suppresses typo expansion.
    IF EXISTS (SELECT FROM context.keyword_window('zirconn',NULL,ARRAY['selected'],false,10,
        NULL,false,false,NULL,NULL,true,1,true,'relevance'))
    THEN RAISE EXCEPTION 'Tag filter changed the visible vocabulary'; END IF;

    SELECT id INTO STRICT selected FROM context.documents WHERE body='zircon';
    SET LOCAL myctx.scopes='context:read';
    SELECT id INTO STRICT aid FROM context.observe_agent(
        '{"client_id":"rank","issuer":"https://example.test","subject":"reader"}',
        extract(epoch FROM now())::bigint+600);
    SET LOCAL myctx.scopes='console:full';
    IF NOT vault.set_agent_access(aid,0,true,false,ARRAY[selected],'{}')
        THEN RAISE EXCEPTION 'Selection failed'; END IF;
    PERFORM set_config('myctx.agent_id',aid,true);
    SET LOCAL myctx.scopes='context:read';
    before_checks := coalesce(pg_stat_get_xact_function_calls(scalar_check),0);
    before_batches := coalesce(pg_stat_get_xact_function_calls(batch_check),0);
    -- The same spelling in unselected documents cannot suppress a visible
    -- typo correction. Neither word may cause a per-document grant check.
    IF ARRAY(SELECT doc_id FROM context.keyword_window('zirconn recording',NULL,NULL,false,10,
        NULL,false,false,NULL,NULL,true,1,true,'relevance') WHERE match_kind='fuzzy')
        IS DISTINCT FROM ARRAY[selected] THEN RAISE EXCEPTION 'Wrong agent vocabulary'; END IF;
    IF coalesce(pg_stat_get_xact_function_calls(scalar_check),0) <> before_checks
       OR coalesce(pg_stat_get_xact_function_calls(batch_check),0) <> before_batches+1
       THEN RAISE EXCEPTION 'Expansion repeated access checks'; END IF;
    IF EXISTS (SELECT FROM context.my_search_expansions('recordin') WHERE word='recording')
       THEN RAISE EXCEPTION 'Direct expansion exposed an unselected word'; END IF;

    -- Direct SQL retains invoker RLS. Count just the grant set for spelling.
    before_batches := coalesce(pg_stat_get_xact_function_calls(batch_check),0);
    IF ARRAY(SELECT id FROM context.rank_search('zirconn recording',NULL,NULL,false,10,NULL)
             WHERE match_type='fuzzy') IS DISTINCT FROM ARRAY[selected]
       THEN RAISE EXCEPTION 'Direct ranking lost the selected typo match'; END IF;
    IF coalesce(pg_stat_get_xact_function_calls(batch_check),0)<>before_batches+1
       THEN RAISE EXCEPTION 'Direct spelling checks repeated grants per word'; END IF;
    before_batches := coalesce(pg_stat_get_xact_function_calls(batch_check),0);
    PERFORM * FROM context.my_search_expansions('zx');
    PERFORM * FROM context.search_spelling(ARRAY['a','?','to']);
    SET LOCAL myctx.scopes='sources:read';
    IF EXISTS (SELECT FROM context.search_spelling(ARRAY['zirconn','recording']))
       THEN RAISE EXCEPTION 'Spelling without read scope'; END IF;
    IF coalesce(pg_stat_get_xact_function_calls(batch_check),0)<>before_batches
       THEN RAISE EXCEPTION 'Unnecessary grant lookup for ineligible spelling inputs'; END IF;
END;
$$;
-- Force an indexable plan on this tiny fixture. Two letters skip the
-- separate spelling probe, so only ranking can touch the vector index.
RESET ROLE;
SET LOCAL myctx.agent_id='';
SET LOCAL myctx.scopes='console:full';
SET LOCAL ROLE myctx_vault;
INSERT INTO context.documents(space,title,body) VALUES ('rank_owner','Index fixture','zx');
RESET ROLE;
ANALYZE context.documents;
SET LOCAL ROLE myctx_vault;
SET LOCAL plan_cache_mode=force_custom_plan;
SET LOCAL enable_seqscan=off;
SET LOCAL jit=off;
DO $$
DECLARE
    idx regclass := 'context.idx_documents_search_tsv'::regclass;
    initial bigint := pg_stat_get_xact_tuples_returned(idx);
BEGIN
    IF (SELECT count(*) FROM context.keyword_window('zx',NULL,NULL,false,10,NULL,false,false,
            NULL,NULL,false,1,true,'relevance'))<>1 OR pg_stat_get_xact_tuples_returned(idx)<=initial
        THEN RAISE EXCEPTION 'Ranking failed to probe the full-text index'; END IF;
END;
$$;

-- Ordinary name and description matches do not depend on a page hit.
-- Neither a page edit nor a rename has to change the document version.
DO $$
DECLARE
    parent uuid;
    fid uuid;
    hints jsonb;
    evidence jsonb;
BEGIN
    SET LOCAL ROLE myctx_vault;
    SET LOCAL myctx.scopes='console:full';
    INSERT INTO context.documents(space,title) VALUES ('rank_owner','Attachment') RETURNING id INTO parent;
    INSERT INTO vault.files(document_id,filename,mime_type,data)
        VALUES (parent,'Résumé.pdf','application/pdf','sample') RETURNING id INTO fid;
    INSERT INTO vault.file_pages(file_id,checksum,extractor,page_no,body)
        SELECT id,checksum,1,1,'resume text' FROM vault.files WHERE id=fid;
    SELECT w.evidence INTO STRICT hints FROM context.keyword_window('"resume"',NULL,NULL,false,
        10,NULL,false,false,NULL,NULL,true,1,false,'relevance') w WHERE w.doc_id=parent;
    IF hints->0->>'page' IS DISTINCT FROM '1' THEN RAISE EXCEPTION 'Missing initial page'; END IF;
    RESET ROLE;
    UPDATE vault.file_pages SET body='different text' WHERE file_id=fid;
    SET LOCAL ROLE myctx_vault;
    evidence := context.keyword_evidence(parent,hints,'"resume"',1);
    IF evidence->0->>'filename' IS DISTINCT FROM 'Résumé.pdf' OR evidence->0 ?| ARRAY['page','excerpt']
        THEN RAISE EXCEPTION 'Stale passage obscured the filename match'; END IF;

    SELECT w.evidence INTO STRICT hints FROM context.keyword_window('resume',NULL,NULL,false,
        10,NULL,false,false,NULL,NULL,true,1,true,'relevance') w WHERE w.doc_id=parent;
    UPDATE vault.files SET filename='other.pdf' WHERE id=fid;
    IF context.keyword_evidence(parent,hints,'resume',1) IS NOT NULL
        THEN RAISE EXCEPTION 'Unrelated filename returned after rename'; END IF;
    UPDATE vault.files SET description='Updated résumé' WHERE id=fid;
    IF context.keyword_evidence(parent,hints,'resume',1)->0->>'filename' IS DISTINCT FROM 'other.pdf'
        THEN RAISE EXCEPTION 'Missing current description match'; END IF;
    UPDATE vault.files SET description=NULL WHERE id=fid;
    IF context.keyword_evidence(parent,hints,'resume',1) IS NOT NULL
        THEN RAISE EXCEPTION 'Stale description matched'; END IF;
END;
$$;
ROLLBACK;

-- Pin the order and match types of the keyword ranking. No title or
-- attachment in this fixture matches the query.
BEGIN;
\ir ../../helpers/blob.sql
SET LOCAL plan_cache_mode = force_generic_plan;
SET LOCAL track_functions = 'all';
INSERT INTO context.users (username) VALUES ('rank_owner');
SELECT set_config('myctx.user_id', context.resolve_user_id('rank_owner')::text, true);
SET LOCAL ROLE myctx_user;
SELECT set_config('myctx.scopes', 'console:full', true);
INSERT INTO context.documents (space, title, body, tags)
SELECT
  'rank_owner',
  'Memo ' || n,
  body,
  ARRAY['selected']
FROM unnest(ARRAY[
  'repo review', 'review of the repo', 'repo review draft',
  'repo only', 'review', 'repo review', 'outside the query', 'zircon'
]) WITH ORDINALITY f (body, n
);
INSERT INTO context.documents (space, title, body)
SELECT
  'rank_owner',
  'Extra ' || n,
  'zirconn recording'
FROM generate_series(1, 128) n;

DO $$
DECLARE
    q text;
    n integer;
    expected text[];
    actual text[];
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

    FOR q,expected IN VALUES
        ('repo review',ARRAY['1 fts','6 fts','2 fts','3 fts','5 partial','4 partial']),
        -- The rarer word wins between two documents of the same length.
        ('review zircon',ARRAY['8 partial','5 partial','1 partial','6 partial','2 partial','3 partial']),
        ('review OR repo',ARRAY['1 fts','6 fts','2 fts','3 fts','5 partial','4 partial']),
        ('"repo review"',ARRAY['1 fts','6 fts','3 fts']),
        ('repo -draft',ARRAY['4 fts','1 fts','6 fts','2 fts']),
        ('"repo review" -draft',ARRAY['1 fts','6 fts']),
        ('revieww',ARRAY['5 fuzzy','1 fuzzy','6 fuzzy','2 fuzzy','3 fuzzy']),
        ('noresults',NULL)
    LOOP
        FOREACH n IN ARRAY ARRAY[1,10] LOOP
            SELECT array_agg(substr(title,6)||' '||match_kind ORDER BY ordinality) INTO actual
            FROM context.keyword_window(q,NULL,ARRAY['selected'],false,n,NULL,false,false,
                NULL,NULL,true,1,false,'relevance') WITH ORDINALITY
            JOIN context.documents ON id=doc_id;
            IF actual IS DISTINCT FROM expected[:n] THEN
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
    -- A correction must not come from an unselected document.
    IF EXISTS (SELECT FROM context.search('recordin')) THEN RAISE EXCEPTION 'Typo exposed an unselected word'; END IF;
    SET LOCAL myctx.scopes='sources:read';
    IF EXISTS (SELECT FROM context.search('zirconn recording')) THEN RAISE EXCEPTION 'Search without read scope'; END IF;
END;
$$;
-- Force an indexable plan on this tiny fixture. Two letters skip the
-- separate spelling probe, so only ranking can touch the vector index.
RESET ROLE;
SELECT set_config('myctx.agent_id', '', true);
SELECT set_config('myctx.scopes', 'console:full', true);
SET LOCAL ROLE myctx_user;
INSERT INTO context.documents (space, title, body) VALUES ('rank_owner', 'Index fixture', 'zx');
RESET ROLE;
ANALYZE context.documents;
SET LOCAL ROLE myctx_user;
SET LOCAL plan_cache_mode = force_custom_plan;
SET LOCAL enable_seqscan = off;
SET LOCAL jit = off;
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
    SET LOCAL ROLE myctx_user;
    SET LOCAL myctx.scopes='console:full';
    INSERT INTO context.documents(space,title) VALUES ('rank_owner','Attachment') RETURNING id INTO parent;
    INSERT INTO vault.files(document_id,filename,mime_type,checksum)
        VALUES (parent,'Résumé.pdf','application/pdf',pg_temp.blob('sample')) RETURNING id INTO fid;
    INSERT INTO vault.file_pages(file_id,checksum,extractor,page_no,body)
        SELECT id,checksum,1,1,'resume text' FROM vault.files WHERE id=fid;
    SELECT w.evidence INTO STRICT hints FROM context.keyword_window('"resume"',NULL,NULL,false,
        10,NULL,false,false,NULL,NULL,true,1,false,'relevance') w WHERE w.doc_id=parent;
    IF hints->0->>'page' IS DISTINCT FROM '1' THEN RAISE EXCEPTION 'Missing initial page'; END IF;
    RESET ROLE;
    UPDATE vault.file_pages SET body='different text' WHERE file_id=fid;
    SET LOCAL ROLE myctx_user;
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

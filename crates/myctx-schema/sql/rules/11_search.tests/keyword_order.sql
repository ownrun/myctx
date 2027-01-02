-- Pin the order and match types of the keyword ranking. No title or
-- attachment in this fixture matches the query.
BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/blob.sql
SET LOCAL plan_cache_mode = force_generic_plan;
SET LOCAL track_functions = 'all';
INSERT INTO context.users (username) VALUES ('rank_owner');
SELECT set_config('myctx.user_id', context.resolve_user_id('rank_owner')::text, true);
SET LOCAL ROLE myctx_request;
SELECT set_config('myctx.scopes', 'console:full', true);
SELECT context.add_record('document', 'rank_owner', 'Memo ' || n, body, p_tags => ARRAY['selected'])
FROM unnest(ARRAY[
  'repo review', 'review of the repo', 'repo review draft',
  'repo only', 'review', 'repo review', 'outside the query', 'zircon'
]) WITH ORDINALITY f (body, n
);
SELECT context.add_record('document', 'rank_owner', 'Extra ' || n, 'zirconn recording')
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
    scalar_check regprocedure := 'context.my_record_access(uuid)'::regprocedure;
    batch_check regprocedure := 'context.my_records()'::regprocedure;
BEGIN
    IF has_function_privilege('context._expand_readable(text,uuid[])','EXECUTE')
       OR has_function_privilege('context._rank_keywords(text,integer,uuid[],uuid[],uuid[])','EXECUTE')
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
            SELECT array_agg(substr(title,6)||' '||match_type ORDER BY ordinality) INTO actual
            FROM context.search_records(q,p_tags=>ARRAY['selected'],p_limit=>n) WITH ORDINALITY
            JOIN context.records ON id=record_id;
            IF actual IS DISTINCT FROM expected[:n] THEN
                RAISE EXCEPTION 'Rank mismatch for % at %: % vs %',q,n,actual,expected;
            END IF;
        END LOOP;
    END LOOP;

    -- Exact spelling outside the tag filter suppresses typo expansion.
    IF EXISTS (SELECT FROM context.search_records('zirconn',p_tags=>ARRAY['selected']))
    THEN RAISE EXCEPTION 'Tag filter changed the visible vocabulary'; END IF;

    SELECT record_id INTO STRICT selected FROM context.record_texts WHERE body='zircon';
    SET LOCAL myctx.scopes='context:read';
    SELECT id INTO STRICT aid FROM context.observe_agent(
        '{"client_id":"rank","issuer":"https://example.test","subject":"reader"}',
        extract(epoch FROM now())::bigint+600);
    SET LOCAL myctx.scopes='console:full';
    IF NOT context.set_agent_access(aid,0,true,'read',ARRAY[selected],'{}')
        THEN RAISE EXCEPTION 'Selection failed'; END IF;
    PERFORM set_config('myctx.agent_id',aid,true);
    SET LOCAL myctx.scopes='context:read';
    before_checks := coalesce(pg_stat_get_xact_function_calls(scalar_check),0);
    before_batches := coalesce(pg_stat_get_xact_function_calls(batch_check),0);
    -- The same spelling in unselected documents cannot suppress a visible
    -- typo correction. Neither word may cause a per-document grant check.
    IF ARRAY(SELECT record_id FROM context.search_records('zirconn recording') WHERE match_type='fuzzy')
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
SET LOCAL ROLE myctx_request;
SELECT context.add_record('document', 'rank_owner', 'Index fixture', 'zx');
RESET ROLE;
ANALYZE context.records, context.record_words;
SET LOCAL ROLE myctx_request;
SET LOCAL plan_cache_mode = force_custom_plan;
SET LOCAL enable_seqscan = off;
SET LOCAL jit = off;
DO $$
DECLARE
    idx regclass := 'context.record_words_terms'::regclass;
    initial bigint := pg_stat_get_xact_tuples_returned(idx);
BEGIN
    IF (SELECT count(*) FROM context.search_records('zx'))<>1 OR pg_stat_get_xact_tuples_returned(idx)<=initial
        THEN RAISE EXCEPTION 'Ranking failed to probe the full-text index'; END IF;
END;
$$;

-- A match on a name does not depend on a page hit. The excerpt is read after the search, so a page that changed
-- meanwhile gives none.
DO $$
DECLARE
    fid uuid;
    hit record;
BEGIN
    fid := context.add_record('file', 'rank_owner', 'Résumé.pdf', p_mime=>'application/pdf', p_checksum=>pg_temp.blob('sample'));
    PERFORM pg_temp.page(fid, 1, 'resume text');
    SELECT * INTO STRICT hit FROM context.search_records('"resume"');
    IF (hit.record_id,hit.page,hit.can_read) IS DISTINCT FROM (fid,1,true) THEN RAISE EXCEPTION 'Missing initial page: %',hit; END IF;
    IF context.page_match(fid,hit.extractor,hit.page,'"resume"') IS DISTINCT FROM 'resume text' THEN RAISE EXCEPTION 'Missing excerpt'; END IF;
    RESET ROLE;
    UPDATE context.record_pages SET body='different text' WHERE record_id=fid;
    SET LOCAL ROLE myctx_request;
    IF context.page_match(fid,hit.extractor,hit.page,'"resume"') IS NOT NULL THEN RAISE EXCEPTION 'Stale excerpt'; END IF;
    SELECT * INTO STRICT hit FROM context.search_records('"resume"');
    IF hit.record_id IS DISTINCT FROM fid OR hit.page IS NOT NULL THEN RAISE EXCEPTION 'Page obscured the name match: %',hit; END IF;
    PERFORM pg_temp.replace_file(fid, 'application/pdf', pg_temp.blob('other'));
    IF EXISTS (SELECT FROM context.search_records('different')) THEN RAISE EXCEPTION 'A replaced version still matched'; END IF;
END;
$$;
ROLLBACK;

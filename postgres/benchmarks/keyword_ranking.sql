-- As postgres, run with psql -X -f on a disposable migrated database.
-- Compare the same selective, missing and broad queries on each revision.
-- For nested plans, optionally load auto_explain in the session and set
-- log_nested_statements, log_analyze and a duration threshold before running the benchmark.
\set ON_ERROR_STOP on
BEGIN;
SET LOCAL myctx.caller = 'background';
SELECT format('GRANT TEMPORARY ON DATABASE %I TO myctx_user, myctx_vault', current_database()) \gexec
SET LOCAL jit=off;
INSERT INTO context.users(username) VALUES ('keyword_bench') RETURNING id AS owner \gset
INSERT INTO context.users(username) VALUES ('keyword_reader') RETURNING id AS reader \gset
SET LOCAL myctx.user_id=:'owner';
SET LOCAL ROLE myctx_vault;
SET LOCAL myctx.scopes='console:full';
INSERT INTO context.documents(space,title,body)
SELECT 'keyword_bench','Project '||n,
       CASE WHEN n%256=0 THEN 'repo review ' ELSE '' END || 'common ' ||
       (SELECT string_agg('word'||k,' ') FROM generate_series(1,340) k)
FROM generate_series(1,4096) n;
-- The reader can access 32 shared documents but the requesting agent
-- selects only 16. Exactly one selected document contains the rare words.
INSERT INTO context.document_members(document_id,user_id,role)
SELECT id,:'reader','read' FROM context.documents
WHERE title='Project 256' OR title IN (SELECT 'Project '||n FROM generate_series(1,31) n);
SET LOCAL myctx.user_id=:'reader';
SET LOCAL myctx.scopes='context:read';
SELECT id AS agent FROM context.observe_agent(
    '{"client_id":"bench","issuer":"https://example.test","subject":"reader"}',
    extract(epoch FROM now())::bigint+600) \gset
SET LOCAL myctx.scopes='console:full';
SELECT vault.set_agent_access(:'agent',0,true,false,ARRAY(
    SELECT id FROM context.documents WHERE title='Project 256'
    OR title IN (SELECT 'Project '||n FROM generate_series(1,15) n)
),'{}');
RESET ROLE;
-- Simulate a settled index after bulk loading, without committing the fixture.
SELECT gin_clean_pending_list('context.idx_documents_search_tsv');
ANALYZE context.documents,context.document_members,context.title_terms;
SET LOCAL ROLE myctx_vault;
SET LOCAL myctx.scopes='context:read,vault:read';

CREATE FUNCTION pg_temp.measure(caller text, visible integer) RETURNS void
LANGUAGE plpgsql AS $$
DECLARE
    mode text;
    sample integer;
    q text;
    expected integer;
    readable uuid[] := ARRAY(SELECT context.search_readable_documents());
    hits uuid[];
    start_time timestamptz;
    elapsed numeric;
    idx regclass := 'context.idx_documents_search_tsv'::regclass;
    initial bigint;
BEGIN
    IF cardinality(readable)<>visible THEN
        RAISE EXCEPTION 'Unexpected access for %',caller;
    END IF;
    FOREACH mode IN ARRAY ARRAY['auto','force_generic_plan'] LOOP
        PERFORM set_config('plan_cache_mode',mode,true);
        FOR sample IN 0..5 LOOP
            FOR q,expected IN VALUES ('repo review',CASE WHEN caller='owner' THEN 16 ELSE 1 END),
                                      ('missingword',0),('common',least(visible,100)) LOOP
                initial := pg_stat_get_xact_tuples_returned(idx);
                start_time := clock_timestamp();
                hits := ARRAY(SELECT doc_id FROM context.keyword_window(
                    q,NULL,NULL,false,100,NULL,false,false,NULL,NULL,true,1,true,'relevance'));
                elapsed := round(extract(epoch FROM clock_timestamp()-start_time)*1000,2);
                IF cardinality(hits)<>expected OR NOT hits <@ readable THEN
                    RAISE EXCEPTION 'Wrong count or inaccessible hit for % and %',caller,q;
                END IF;
                IF sample>0 THEN
                    RAISE NOTICE '% % run %, %, % hits, % ms, % GIN tuples including spelling',
                        caller,mode,sample,q,cardinality(hits),elapsed,pg_stat_get_xact_tuples_returned(idx)-initial;
                END IF;
            END LOOP;
        END LOOP;
    END LOOP;
END;
$$;
SET LOCAL myctx.agent_id=:'agent';
SELECT pg_temp.measure('agent',16);
SET LOCAL myctx.agent_id='';
SET LOCAL myctx.user_id=:'owner';
SELECT pg_temp.measure('owner',4096);
ROLLBACK;

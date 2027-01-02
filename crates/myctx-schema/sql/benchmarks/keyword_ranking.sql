-- Run as postgres on a disposable migrated database.
-- Compare the same selective, missing and broad queries on each revision.
-- For nested plans, optionally load auto_explain in the session and set
-- log_nested_statements, log_analyze and a duration threshold before running the benchmark.
\set ON_ERROR_STOP on
BEGIN;
SET LOCAL myctx.caller = 'background';
SELECT format('GRANT TEMPORARY ON DATABASE %I TO myctx_request', current_database()) \gexec
SET LOCAL jit=off;
INSERT INTO context.users(username) VALUES ('keyword_bench') RETURNING id AS owner \gset
INSERT INTO context.users(username) VALUES ('keyword_reader') RETURNING id AS reader \gset
SET LOCAL myctx.user_id=:'owner';
SET LOCAL ROLE myctx_request;
SET LOCAL myctx.scopes='console:full';
SELECT count(context.add_record('document','keyword_bench','Project '||n,
       CASE WHEN n%256=0 THEN 'repo review ' ELSE '' END || 'common ' ||
       (SELECT string_agg('word'||k,' ') FROM generate_series(1,340) k)))
FROM generate_series(1,4096) n;
-- The reader can access 32 shared records but the requesting agent
-- selects only 16. Exactly one selected record contains the rare words.
INSERT INTO context.record_members(record_id,user_id,role)
SELECT id,:'reader','read' FROM context.records
WHERE title='Project 256' OR title IN (SELECT 'Project '||n FROM generate_series(1,31) n);
SET LOCAL myctx.user_id=:'reader';
SET LOCAL myctx.scopes='context:read';
SELECT id AS agent FROM context.observe_agent(
    '{"client_id":"bench","issuer":"https://example.test","subject":"reader"}',
    extract(epoch FROM now())::bigint+600) \gset
SET LOCAL myctx.scopes='console:full';
SELECT context.set_agent_access(:'agent',0,true,'read',ARRAY(
    SELECT id FROM context.records WHERE title='Project 256'
    OR title IN (SELECT 'Project '||n FROM generate_series(1,15) n)
),'{}');
RESET ROLE;
-- Simulate a settled index after bulk loading, without committing the fixture.
SELECT gin_clean_pending_list('context.record_words_terms');
ANALYZE context.records,context.record_words,context.record_members,context.record_titles;
-- What it costs when a record becomes sensitive or ordinary again.
\timing on
SELECT context.rebuild_vocabulary();
\timing off
SET LOCAL ROLE myctx_request;
SET LOCAL myctx.scopes='context:read,vault:read';

CREATE FUNCTION pg_temp.measure(caller text, visible integer) RETURNS void
LANGUAGE plpgsql AS $$
DECLARE
    mode text;
    sample integer;
    q text;
    expected integer;
    readable uuid[] := ARRAY(SELECT record_id FROM context.my_records() WHERE can_read);
    hits uuid[];
    start_time timestamptz;
    elapsed numeric;
    idx regclass := 'context.record_words_terms'::regclass;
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
                hits := ARRAY(SELECT record_id FROM context.search_records(q,p_limit=>100));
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

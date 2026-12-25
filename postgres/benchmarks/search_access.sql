-- Run as postgres on an empty disposable migrated database for each revision.
-- psql -X -f postgres/benchmarks/search_access.sql
-- Compare the same owner's direct selection, selected circle and full library.
\set ON_ERROR_STOP on
BEGIN;
SET LOCAL myctx.caller = 'background';
SET LOCAL jit=off;
SET LOCAL plan_cache_mode=force_generic_plan;
INSERT INTO context.users(username) VALUES ('access_bench') RETURNING id AS owner \gset
SET LOCAL myctx.user_id=:'owner';
SET LOCAL ROLE myctx_vault;
SET LOCAL myctx.scopes='console:full';
INSERT INTO context.documents(space,title,body)
SELECT 'access_bench','Project '||n,'common' FROM generate_series(1,4096) n;
INSERT INTO context.circles(name) VALUES ('access_all');
INSERT INTO context.document_circles(document_id,circle,access)
SELECT id,'access_all','read' FROM context.documents;
SET LOCAL myctx.scopes='context:read';
SELECT id AS small_agent FROM context.observe_agent(
    '{"client_id":"small","issuer":"https://example.test","subject":"owner"}',
    extract(epoch FROM now())::bigint+3600) \gset
SELECT id AS large_agent FROM context.observe_agent(
    '{"client_id":"large","issuer":"https://example.test","subject":"owner"}',
    extract(epoch FROM now())::bigint+3600) \gset
SET LOCAL myctx.scopes='console:full';
SELECT vault.set_agent_access(:'small_agent',0,true,true,
    ARRAY(SELECT id FROM context.documents ORDER BY id LIMIT 16),'{}');
SELECT vault.set_agent_access(:'large_agent',0,true,true,'{}',ARRAY['access_all']);
RESET ROLE;
ANALYZE context.document_members,context.document_circles,context.circle_members,vault.agent_documents;
SET LOCAL myctx.scopes='context:read';

-- The private batch derives its caller from the request settings. Keep the
-- point-policy comparison outside the timed loop and skip the first sample.
CREATE FUNCTION pg_temp.measure_access(agent text, expected integer) RETURNS numeric
LANGUAGE plpgsql AS $$
DECLARE
    started timestamptz;
    elapsed double precision[] := '{}';
    hits integer;
BEGIN
    PERFORM set_config('myctx.agent_id',agent,true);
    FOR i IN 0..9 LOOP
        started := clock_timestamp();
        SELECT count(*) INTO hits FROM context._search_access();
        IF i>0 THEN
            elapsed := array_append(elapsed,extract(epoch FROM clock_timestamp()-started)*1000);
        END IF;
        IF hits<>expected THEN RAISE EXCEPTION 'Expected % grants, got %',expected,hits; END IF;
    END LOOP;
    IF EXISTS (SELECT FROM context._search_access() a
               WHERE a.access_level IS DISTINCT FROM context.my_document_access(a.doc)) THEN
        RAISE EXCEPTION 'Batch and point access levels differ';
    END IF;
    RETURN (SELECT round(percentile_cont(0.5) WITHIN GROUP (ORDER BY ms)::numeric,3)
            FROM unnest(elapsed) AS samples(ms));
END;
$$;

SELECT label,pg_temp.measure_access(agent,expected) AS median_ms
FROM (VALUES ('16 selected',:'small_agent',16),('whole circle',:'large_agent',4096),
             ('unrestricted','',4096)) scenarios(label,agent,expected);
ROLLBACK;
